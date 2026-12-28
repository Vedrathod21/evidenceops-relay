/**
 * Non-destructive Evidence Lifecycle Overlay (evidence_lifecycle.json).
 *
 * Design invariant:
 * Signed EvidenceObjects, raw content/ binaries, meta/*.json, and chain.json
 * are strictly immutable after ingestion. Operational lifecycle attributes
 * (categories, tags, owners, expiration dates, retention policies, review/approval
 * workflow, review history, and archival flag) live in this separate sidecar store
 * so cryptographic signatures and chain hashes are never mutated.
 */

import fs from 'node:fs';
import path from 'node:path';

import { utcNowIso, writeFileAtomic } from './crypto.ts';

export type LifecycleStatus = 'pending_review' | 'approved' | 'needs_update' | 'archived';

export interface ReviewHistoryEntry {
  timestamp: string;
  reviewer: string;
  status: LifecycleStatus;
  note: string;
}

export interface EvidenceLifecycleRecord {
  evidence_id: string;
  category: string;
  tags: string[];
  owner: string;
  expires_at: string | null;
  retention_policy: string;
  status: LifecycleStatus;
  archived: boolean;
  updated_at: string;
  review_history: ReviewHistoryEntry[];
}

export interface LifecycleUpdateInput {
  category?: string;
  tags?: string[];
  owner?: string;
  expires_at?: string | null;
  retention_policy?: string;
  status?: LifecycleStatus;
  archived?: boolean;
  reviewer?: string;
  note?: string;
}

const VALID_STATUSES = new Set<LifecycleStatus>([
  'pending_review',
  'approved',
  'needs_update',
  'archived',
]);

const SAFE_ID_PATTERN = /^[a-zA-Z0-9_-]+$/;

function defaultRecord(evidenceId: string): EvidenceLifecycleRecord {
  return {
    evidence_id: evidenceId,
    category: 'general',
    tags: [],
    owner: 'Unassigned',
    expires_at: null,
    retention_policy: '7 years (default)',
    status: 'pending_review',
    archived: false,
    updated_at: utcNowIso(),
    review_history: [],
  };
}

export class EvidenceLifecycleManager {
  private filePath: string;
  private records = new Map<string, EvidenceLifecycleRecord>();

  constructor(storeRoot: string) {
    this.filePath = path.join(path.resolve(storeRoot), 'evidence_lifecycle.json');
    this.load();
  }

  private load(): void {
    if (!fs.existsSync(this.filePath)) return;
    try {
      const parsed = JSON.parse(fs.readFileSync(this.filePath, 'utf-8')) as Record<
        string,
        EvidenceLifecycleRecord
      >;
      if (parsed && typeof parsed === 'object') {
        for (const [id, rec] of Object.entries(parsed)) {
          if (SAFE_ID_PATTERN.test(id) && rec && typeof rec === 'object') {
            this.records.set(id, {
              ...defaultRecord(id),
              ...rec,
              evidence_id: id,
              tags: Array.isArray(rec.tags) ? rec.tags.map(String) : [],
              review_history: Array.isArray(rec.review_history) ? rec.review_history : [],
            });
          }
        }
      }
    } catch {
      this.records = new Map();
    }
  }

  private save(): void {
    const out: Record<string, EvidenceLifecycleRecord> = {};
    for (const [id, rec] of this.records.entries()) {
      out[id] = rec;
    }
    writeFileAtomic(this.filePath, JSON.stringify(out, null, 2));
  }

  get(evidenceId: string): EvidenceLifecycleRecord {
    return this.records.get(evidenceId) ?? defaultRecord(evidenceId);
  }

  listAll(): Record<string, EvidenceLifecycleRecord> {
    const out: Record<string, EvidenceLifecycleRecord> = {};
    for (const [id, rec] of this.records.entries()) {
      out[id] = { ...rec, tags: [...rec.tags], review_history: [...rec.review_history] };
    }
    return out;
  }

  update(evidenceId: string, patch: LifecycleUpdateInput): EvidenceLifecycleRecord {
    if (!SAFE_ID_PATTERN.test(evidenceId)) {
      throw new Error('Invalid evidence ID');
    }
    const existing = this.records.get(evidenceId) ?? defaultRecord(evidenceId);
    const now = utcNowIso();
    const next: EvidenceLifecycleRecord = {
      ...existing,
      tags: [...existing.tags],
      review_history: [...existing.review_history],
      updated_at: now,
    };

    if (typeof patch.category === 'string' && patch.category.trim()) {
      next.category = patch.category.trim().slice(0, 64);
    }
    if (Array.isArray(patch.tags)) {
      const clean = Array.from(
        new Set(
          patch.tags
            .map((t) => String(t).trim().toLowerCase())
            .filter((t) => t.length > 0 && t.length <= 32),
        ),
      ).slice(0, 20);
      next.tags = clean;
    }
    if (typeof patch.owner === 'string' && patch.owner.trim()) {
      next.owner = patch.owner.trim().slice(0, 120);
    }
    if (patch.expires_at === null || (typeof patch.expires_at === 'string' && patch.expires_at.trim() === '')) {
      next.expires_at = null;
    } else if (typeof patch.expires_at === 'string') {
      next.expires_at = patch.expires_at.trim().slice(0, 40);
    }
    if (typeof patch.retention_policy === 'string' && patch.retention_policy.trim()) {
      next.retention_policy = patch.retention_policy.trim().slice(0, 120);
    }
    if (typeof patch.archived === 'boolean') {
      next.archived = patch.archived;
      if (patch.archived) {
        next.status = 'archived';
      }
    }
    let statusChanged = false;
    if (typeof patch.status === 'string' && VALID_STATUSES.has(patch.status as LifecycleStatus)) {
      statusChanged = patch.status !== existing.status;
      next.status = patch.status as LifecycleStatus;
      next.archived = next.status === 'archived';
    }
    if (statusChanged || (typeof patch.note === 'string' && patch.note.trim())) {
      next.review_history.push({
        timestamp: now,
        reviewer:
          typeof patch.reviewer === 'string' && patch.reviewer.trim()
            ? patch.reviewer.trim().slice(0, 120)
            : 'Workspace Reviewer',
        status: next.status,
        note:
          typeof patch.note === 'string' && patch.note.trim()
            ? patch.note.trim().slice(0, 500)
            : `Updated status to ${next.status}`,
      });
    }

    this.records.set(evidenceId, next);
    this.save();
    return { ...next, tags: [...next.tags], review_history: [...next.review_history] };
  }

  reset(): void {
    this.records.clear();
    this.save();
  }
}
