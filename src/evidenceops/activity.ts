/**
 * Tamper-evident, hash-chained security & compliance activity audit log.
 * Records every ingestion, verification, key lifecycle change, governance edit, and export.
 */

import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import { canonicalJson, sha256Bytes, utcNowIso, writeFileAtomic } from './crypto.ts';

export type ActivityCategory =
  | 'evidence'
  | 'verification'
  | 'key'
  | 'control'
  | 'request'
  | 'risk'
  | 'audit'
  | 'alert'
  | 'export'
  | 'system';

export interface ActivityEvent {
  event_id: string;
  index: number;
  timestamp: string;
  category: ActivityCategory;
  action: string;
  actor: string;
  summary: string;
  resource_id: string | null;
  prev_hash: string;
  event_hash: string;
}

export class ActivityLog {
  private filePath: string;
  private events: ActivityEvent[];

  constructor(storeRoot: string) {
    this.filePath = path.join(path.resolve(storeRoot), 'activity_log.json');
    this.events = this.load();
  }

  private load(): ActivityEvent[] {
    if (!fs.existsSync(this.filePath)) return [];
    try {
      const parsed = JSON.parse(fs.readFileSync(this.filePath, 'utf-8')) as ActivityEvent[];
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }

  private save(): void {
    writeFileAtomic(this.filePath, JSON.stringify(this.events, null, 2));
  }

  record(input: {
    category: ActivityCategory;
    action: string;
    summary: string;
    actor?: string;
    resource_id?: string | null;
  }): ActivityEvent {
    const prevHash =
      this.events.length > 0 ? this.events[this.events.length - 1].event_hash : '0'.repeat(64);
    const base = {
      event_id: `evt-${randomUUID().slice(0, 8)}`,
      index: this.events.length,
      timestamp: utcNowIso(),
      category: input.category,
      action: input.action,
      actor: input.actor ?? 'workspace-admin',
      summary: input.summary,
      resource_id: input.resource_id ?? null,
      prev_hash: prevHash,
    };
    const eventHash = sha256Bytes(canonicalJson(base));
    const event: ActivityEvent = { ...base, event_hash: eventHash };
    this.events.push(event);
    // Keep log bounded to last 5000 entries? No — hash chains break if truncated!
    this.save();
    return event;
  }

  list(limit = 100): ActivityEvent[] {
    return [...this.events].reverse().slice(0, Math.max(1, Math.min(limit, 500)));
  }

  verify(): { valid: boolean; count: number; broken_at_index: number | null } {
    for (let i = 0; i < this.events.length; i += 1) {
      const ev = this.events[i];
      const expectedPrev = i > 0 ? this.events[i - 1].event_hash : '0'.repeat(64);
      if (ev.prev_hash !== expectedPrev) {
        return { valid: false, count: this.events.length, broken_at_index: i };
      }
      const { event_hash, ...rest } = ev;
      const computed = sha256Bytes(canonicalJson(rest));
      if (computed !== event_hash) {
        return { valid: false, count: this.events.length, broken_at_index: i };
      }
    }
    return { valid: true, count: this.events.length, broken_at_index: null };
  }

  reset(): void {
    this.events = [];
    this.save();
  }
}
