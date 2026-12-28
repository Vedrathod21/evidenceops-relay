/**
 * Enterprise Risk Register Engine.
 * Supports configurable likelihood x impact scoring (1-25), residual risk,
 * treatment plans, ownership, and control/evidence traceability.
 */

import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import { utcNowIso, writeFileAtomic } from './crypto.ts';

export type RiskStatus = 'open' | 'mitigating' | 'accepted' | 'closed';
export type RiskSeverity = 'low' | 'medium' | 'high' | 'critical';

export interface RiskItem {
  risk_id: string;
  title: string;
  category: string;
  description: string;
  likelihood: number; // 1..5
  impact: number; // 1..5
  inherent_score: number;
  severity: RiskSeverity;
  residual_likelihood: number; // 1..5
  residual_impact: number; // 1..5
  residual_score: number;
  owner: string;
  treatment_plan: string;
  status: RiskStatus;
  control_ids: string[];
  review_date: string;
  created_at: string;
  updated_at: string;
}

export function scoreToSeverity(score: number): RiskSeverity {
  if (score >= 16) return 'critical';
  if (score >= 10) return 'high';
  if (score >= 5) return 'medium';
  return 'low';
}

function clampScale(val: unknown, fallback = 3): number {
  const num = Number(val);
  if (!Number.isFinite(num)) return fallback;
  return Math.max(1, Math.min(5, Math.round(num)));
}

function defaultRisks(): RiskItem[] {
  const now = utcNowIso();
  return [
    {
      risk_id: 'risk-offboard-lag',
      title: 'Delayed Access Revocation After Employee Offboarding',
      category: 'Access Control',
      description: 'Stale SaaS or privileged accounts remaining active after termination create unauthorized access exposure and SOC 2 CC6.3 audit findings.',
      likelihood: 3,
      impact: 5,
      inherent_score: 15,
      severity: 'high',
      residual_likelihood: 2,
      residual_impact: 4,
      residual_score: 8,
      owner: 'Marcus Chen',
      treatment_plan: 'Collect monthly HR-to-IdP reconciliation CSV exports signed into the EvidenceOps chain.',
      status: 'mitigating',
      control_ids: ['CC6.3', 'A.8.2'],
      review_date: '2027-01-15',
      created_at: now,
      updated_at: now,
    },
    {
      risk_id: 'risk-log-retention',
      title: 'Insufficient Immutable Log Retention Coverage',
      category: 'Security Monitoring',
      description: 'Production API and identity logs without verified archival retention can fail ISO 27001 A.8.15 reviews and impede incident forensics.',
      likelihood: 3,
      impact: 4,
      inherent_score: 12,
      severity: 'high',
      residual_likelihood: 1,
      residual_impact: 4,
      residual_score: 4,
      owner: 'Devon Brooks',
      treatment_plan: 'Ingest automated JSON retention configuration snapshots weekly and alert on drift.',
      status: 'open',
      control_ids: ['A.8.15', 'CC7.1'],
      review_date: '2027-01-10',
      created_at: now,
      updated_at: now,
    },
    {
      risk_id: 'risk-evidence-tamper',
      title: 'Point-in-Time Screenshot Integrity & Version Confusion',
      category: 'Audit Readiness',
      description: 'Ad-hoc spreadsheet trackers and static screenshots lack cryptographic provenance and version lineage during external audits.',
      likelihood: 2,
      impact: 4,
      inherent_score: 8,
      severity: 'medium',
      residual_likelihood: 1,
      residual_impact: 3,
      residual_score: 3,
      owner: 'Priya Nair',
      treatment_plan: 'Enforce SHA-256 content hashing, Merkle commitments, and Ed25519 signatures for all audit artifacts.',
      status: 'mitigating',
      control_ids: ['A.5.1', 'CC6.1', 'CC8.1'],
      review_date: '2027-02-01',
      created_at: now,
      updated_at: now,
    },
  ];
}

export class RiskManager {
  private filePath: string;
  private risks: RiskItem[];

  constructor(storeRoot: string) {
    this.filePath = path.join(path.resolve(storeRoot), 'risk_register.json');
    this.risks = this.load();
  }

  private load(): RiskItem[] {
    if (fs.existsSync(this.filePath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(this.filePath, 'utf-8')) as RiskItem[];
        if (Array.isArray(parsed)) return parsed;
      } catch {
        // Fall through to defaults
      }
    }
    const seeded = defaultRisks();
    this.save(seeded);
    return seeded;
  }

  private save(next: RiskItem[] = this.risks): void {
    writeFileAtomic(this.filePath, JSON.stringify(next, null, 2));
  }

  list(): RiskItem[] {
    return [...this.risks].sort((a, b) => b.inherent_score - a.inherent_score);
  }

  create(input: {
    title: string;
    category: string;
    description: string;
    likelihood: number;
    impact: number;
    residual_likelihood?: number;
    residual_impact?: number;
    owner: string;
    treatment_plan: string;
    control_ids: string[];
    review_date: string;
  }): RiskItem {
    const likelihood = clampScale(input.likelihood, 3);
    const impact = clampScale(input.impact, 3);
    const inherent = likelihood * impact;
    const resL = clampScale(input.residual_likelihood ?? Math.max(1, likelihood - 1), likelihood);
    const resI = clampScale(input.residual_impact ?? impact, impact);
    const now = utcNowIso();

    const item: RiskItem = {
      risk_id: `risk-${randomUUID().slice(0, 8)}`,
      title: input.title,
      category: input.category || 'Operational',
      description: input.description,
      likelihood,
      impact,
      inherent_score: inherent,
      severity: scoreToSeverity(inherent),
      residual_likelihood: resL,
      residual_impact: resI,
      residual_score: resL * resI,
      owner: input.owner,
      treatment_plan: input.treatment_plan,
      status: 'open',
      control_ids: input.control_ids,
      review_date: input.review_date,
      created_at: now,
      updated_at: now,
    };
    this.risks.unshift(item);
    this.save();
    return item;
  }

  update(
    riskId: string,
    patch: {
      status?: RiskStatus;
      treatment_plan?: string;
      owner?: string;
      residual_likelihood?: number;
      residual_impact?: number;
    },
  ): RiskItem | undefined {
    const target = this.risks.find((r) => r.risk_id === riskId);
    if (!target) return undefined;
    if (patch.status && ['open', 'mitigating', 'accepted', 'closed'].includes(patch.status)) {
      target.status = patch.status;
    }
    if (typeof patch.treatment_plan === 'string') {
      target.treatment_plan = patch.treatment_plan.trim();
    }
    if (typeof patch.owner === 'string' && patch.owner.trim()) {
      target.owner = patch.owner.trim();
    }
    if (patch.residual_likelihood !== undefined) {
      target.residual_likelihood = clampScale(patch.residual_likelihood, target.residual_likelihood);
    }
    if (patch.residual_impact !== undefined) {
      target.residual_impact = clampScale(patch.residual_impact, target.residual_impact);
    }
    target.residual_score = target.residual_likelihood * target.residual_impact;
    target.updated_at = utcNowIso();
    this.save();
    return { ...target };
  }

  delete(riskId: string): boolean {
    const before = this.risks.length;
    this.risks = this.risks.filter((r) => r.risk_id !== riskId);
    if (this.risks.length !== before) {
      this.save();
      return true;
    }
    return false;
  }

  reset(): void {
    this.risks = [];
    this.save();
  }
}
