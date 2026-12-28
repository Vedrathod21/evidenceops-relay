/**
 * Audit Engagement & Findings Management Engine.
 * Tracks SOC 2 / ISO 27001 audit periods, scope, auditor findings, and corrective actions.
 */

import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import { utcNowIso, writeFileAtomic } from './crypto.ts';

export type AuditStatus = 'planning' | 'fieldwork' | 'review' | 'completed';
export type FindingSeverity = 'observation' | 'low' | 'medium' | 'high';
export type FindingStatus = 'open' | 'in_progress' | 'remediated' | 'accepted';

export interface AuditFinding {
  finding_id: string;
  control_id: string;
  title: string;
  description: string;
  severity: FindingSeverity;
  status: FindingStatus;
  owner: string;
  corrective_action: string;
  due_date: string;
  created_at: string;
  updated_at: string;
}

export interface AuditEngagement {
  audit_id: string;
  name: string;
  framework: 'SOC2' | 'ISO27001' | 'SOC2 + ISO27001';
  auditor_firm: string;
  period_start: string;
  period_end: string;
  scope: string;
  status: AuditStatus;
  findings: AuditFinding[];
  created_at: string;
}

function defaultAudits(): AuditEngagement[] {
  const now = utcNowIso();
  return [
    {
      audit_id: 'aud-soc2-iso-2026',
      name: 'FY 2026 Combined SOC 2 Type II & ISO 27001 Surveillance',
      framework: 'SOC2 + ISO27001',
      auditor_firm: 'External Assurance Partners (Read-Only Package)',
      period_start: '2026-01-01',
      period_end: '2026-12-31',
      scope: 'Production cloud platform, identity & access management, change management, and security logging.',
      status: 'fieldwork',
      created_at: now,
      findings: [
        {
          finding_id: 'fnd-cc63-sample',
          control_id: 'CC6.3',
          title: 'Missing Q4 Offboarding Revocation Artifact',
          description: 'HR termination export reconciled with IdP deactivation timestamps has not yet been ingested into the immutable evidence chain.',
          severity: 'medium',
          status: 'open',
          owner: 'Marcus Chen',
          corrective_action: 'Fulfill pending offboarding collection request using raw CSV export (no screenshots).',
          due_date: '2026-12-31',
          created_at: now,
          updated_at: now,
        },
        {
          finding_id: 'fnd-a815-retention',
          control_id: 'A.8.15',
          title: 'Log Retention Snapshot Pending',
          description: 'Provide machine-readable configuration snapshot verifying >= 365-day immutable archival.',
          severity: 'low',
          status: 'in_progress',
          owner: 'Devon Brooks',
          corrective_action: 'Export JSON retention policy snapshot via MetadataCollector.',
          due_date: '2026-12-30',
          created_at: now,
          updated_at: now,
        },
      ],
    },
  ];
}

export class AuditManager {
  private filePath: string;
  private audits: AuditEngagement[];

  constructor(storeRoot: string) {
    this.filePath = path.join(path.resolve(storeRoot), 'audit_engagements.json');
    this.audits = this.load();
  }

  private load(): AuditEngagement[] {
    if (fs.existsSync(this.filePath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(this.filePath, 'utf-8')) as AuditEngagement[];
        if (Array.isArray(parsed)) return parsed;
      } catch {
        // Fall through to seeded defaults
      }
    }
    const seeded = defaultAudits();
    this.save(seeded);
    return seeded;
  }

  private save(next: AuditEngagement[] = this.audits): void {
    writeFileAtomic(this.filePath, JSON.stringify(next, null, 2));
  }

  list(): AuditEngagement[] {
    return this.audits.map((a) => ({ ...a, findings: [...a.findings] }));
  }

  createAudit(input: {
    name: string;
    framework: 'SOC2' | 'ISO27001' | 'SOC2 + ISO27001';
    auditor_firm: string;
    period_start: string;
    period_end: string;
    scope: string;
  }): AuditEngagement {
    const audit: AuditEngagement = {
      audit_id: `aud-${randomUUID().slice(0, 8)}`,
      name: input.name,
      framework: input.framework,
      auditor_firm: input.auditor_firm,
      period_start: input.period_start,
      period_end: input.period_end,
      scope: input.scope,
      status: 'planning',
      findings: [],
      created_at: utcNowIso(),
    };
    this.audits.unshift(audit);
    this.save();
    return audit;
  }

  updateAuditStatus(auditId: string, status: AuditStatus): AuditEngagement | undefined {
    const target = this.audits.find((a) => a.audit_id === auditId);
    if (!target) return undefined;
    target.status = status;
    this.save();
    return { ...target, findings: [...target.findings] };
  }

  addFinding(
    auditId: string,
    input: {
      control_id: string;
      title: string;
      description: string;
      severity: FindingSeverity;
      owner: string;
      corrective_action: string;
      due_date: string;
    },
  ): AuditFinding | undefined {
    const target = this.audits.find((a) => a.audit_id === auditId);
    if (!target) return undefined;
    const now = utcNowIso();
    const finding: AuditFinding = {
      finding_id: `fnd-${randomUUID().slice(0, 8)}`,
      control_id: input.control_id,
      title: input.title,
      description: input.description,
      severity: input.severity,
      status: 'open',
      owner: input.owner,
      corrective_action: input.corrective_action,
      due_date: input.due_date,
      created_at: now,
      updated_at: now,
    };
    target.findings.unshift(finding);
    this.save();
    return finding;
  }

  updateFindingStatus(
    auditId: string,
    findingId: string,
    status: FindingStatus,
  ): AuditFinding | undefined {
    const target = this.audits.find((a) => a.audit_id === auditId);
    const finding = target?.findings.find((f) => f.finding_id === findingId);
    if (!finding) return undefined;
    finding.status = status;
    finding.updated_at = utcNowIso();
    this.save();
    return { ...finding };
  }

  reset(): void {
    this.audits = [];
    this.save();
  }
}
