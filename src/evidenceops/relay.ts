/**
 * Control ownership, continuous freshness tracking, and evidence collection relay requests.
 * Persists alongside EvidenceStore in relay_state.json without altering chain.json compatibility.
 */

import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import { ControlRegistry, type CrossFrameworkRef } from './controls.ts';
import { EvidenceObject, EvidenceStore } from './core.ts';
import {
  HashChain,
  Signer,
  canonicalJson,
  sha256Bytes,
  utcNowIso,
  writeFileAtomic,
  type HashChainEntry,
} from './crypto.ts';

export type ReviewCadence = 'continuous' | 'monthly' | 'quarterly' | 'annual';
export type RequestStatus = 'open' | 'fulfilled';
export type FreshnessState = 'current' | 'aging' | 'missing';

export interface ControlGovernance {
  control_id: string;
  owner: string;
  owner_email: string;
  cadence: ReviewCadence;
  max_age_days: number;
}

export interface RelayRequest {
  request_id: string;
  control_ids: string[];
  evidence_type: string;
  title: string;
  instructions: string;
  owner: string;
  owner_email: string;
  due_date: string;
  cadence: ReviewCadence;
  status: RequestStatus;
  created_at: string;
  fulfilled_at: string | null;
  fulfilled_evidence_id: string | null;
}

interface RelayStateData {
  governance: Record<string, ControlGovernance>;
  requests: RelayRequest[];
}

export interface ControlMatrixRow {
  id: string;
  framework: 'SOC2' | 'ISO27001' | 'BOTH';
  title: string;
  description: string;
  evidence_types: string[];
  owner: string;
  owner_email: string;
  cadence: ReviewCadence;
  max_age_days: number;
  evidence_count: number;
  latest_evidence_id: string | null;
  latest_collected_at: string | null;
  latest_title: string | null;
  latest_version: string | null;
  age_days: number | null;
  freshness: FreshnessState;
  open_requests: number;
  cross_mappings?: CrossFrameworkRef[];
}

export interface PackageVerificationEntry {
  index: string;
  chain_hash_valid: boolean;
  prev_hash_valid: boolean;
  chain_hash: string;
  payload_hash: string;
  timestamp: string;
  evidence_id: string | null;
  title: string | null;
  payload_matches_chain: boolean | null;
  signature_valid: boolean | null;
}

export interface PackageVerificationResult {
  valid: boolean;
  chain_entries_count: number;
  objects_count: number;
  chain_integrity: boolean;
  signatures_valid: boolean;
  payload_integrity: boolean;
  tip: string | null;
  errors: string[];
  entries: PackageVerificationEntry[];
}

const CADENCE_DAYS: Record<ReviewCadence, number> = {
  continuous: 14,
  monthly: 35,
  quarterly: 100,
  annual: 380,
};

function defaultGovernance(): Record<string, ControlGovernance> {
  return {
    'CC6.1': { control_id: 'CC6.1', owner: 'Priya Nair', owner_email: 'priya.nair@clouddynasty.example', cadence: 'quarterly', max_age_days: 100 },
    'CC6.2': { control_id: 'CC6.2', owner: 'Marcus Chen', owner_email: 'marcus.chen@clouddynasty.example', cadence: 'quarterly', max_age_days: 100 },
    'CC6.3': { control_id: 'CC6.3', owner: 'Marcus Chen', owner_email: 'marcus.chen@clouddynasty.example', cadence: 'monthly', max_age_days: 35 },
    'CC7.1': { control_id: 'CC7.1', owner: 'Devon Brooks', owner_email: 'devon.brooks@clouddynasty.example', cadence: 'continuous', max_age_days: 14 },
    'CC7.2': { control_id: 'CC7.2', owner: 'Devon Brooks', owner_email: 'devon.brooks@clouddynasty.example', cadence: 'monthly', max_age_days: 35 },
    'CC8.1': { control_id: 'CC8.1', owner: 'Elena Rostova', owner_email: 'elena.rostova@clouddynasty.example', cadence: 'monthly', max_age_days: 35 },
    'A.5.1': { control_id: 'A.5.1', owner: 'Priya Nair', owner_email: 'priya.nair@clouddynasty.example', cadence: 'annual', max_age_days: 380 },
    'A.5.10': { control_id: 'A.5.10', owner: 'Sonia Patel', owner_email: 'sonia.patel@clouddynasty.example', cadence: 'annual', max_age_days: 380 },
    'A.8.2': { control_id: 'A.8.2', owner: 'Marcus Chen', owner_email: 'marcus.chen@clouddynasty.example', cadence: 'quarterly', max_age_days: 100 },
    'A.8.9': { control_id: 'A.8.9', owner: 'Elena Rostova', owner_email: 'elena.rostova@clouddynasty.example', cadence: 'monthly', max_age_days: 35 },
    'A.8.15': { control_id: 'A.8.15', owner: 'Devon Brooks', owner_email: 'devon.brooks@clouddynasty.example', cadence: 'continuous', max_age_days: 14 },
    'A.8.16': { control_id: 'A.8.16', owner: 'Devon Brooks', owner_email: 'devon.brooks@clouddynasty.example', cadence: 'monthly', max_age_days: 35 },
  };
}

function defaultRequests(): RelayRequest[] {
  return [
    {
      request_id: 'req-offboarding-2026-q4',
      control_ids: ['CC6.3'],
      evidence_type: 'offboarding',
      title: 'December Offboarding Access Revocation Export',
      instructions: 'Export HR termination list cross-referenced with IdP deactivation timestamps (no screenshots).',
      owner: 'Marcus Chen',
      owner_email: 'marcus.chen@clouddynasty.example',
      due_date: '2026-12-31',
      cadence: 'monthly',
      status: 'open',
      created_at: '2026-12-20T09:00:00.000Z',
      fulfilled_at: null,
      fulfilled_evidence_id: null,
    },
    {
      request_id: 'req-logging-retention-2026-12',
      control_ids: ['A.8.15', 'CC7.1'],
      evidence_type: 'log_retention',
      title: 'Production Audit Log Retention Configuration JSON',
      instructions: 'Upload raw log retention policy snapshot (JSON or YAML) verifying immutable archival >= 365 days.',
      owner: 'Devon Brooks',
      owner_email: 'devon.brooks@clouddynasty.example',
      due_date: '2026-12-30',
      cadence: 'continuous',
      status: 'open',
      created_at: '2026-12-22T14:30:00.000Z',
      fulfilled_at: null,
      fulfilled_evidence_id: null,
    },
    {
      request_id: 'req-aup-2026',
      control_ids: ['A.5.10'],
      evidence_type: 'acknowledgment',
      title: 'Acceptable Use Policy Annual Acknowledgment Summary',
      instructions: 'Provide structured JSON or CSV export of employee acknowledgment completion rate for FY 2026.',
      owner: 'Sonia Patel',
      owner_email: 'sonia.patel@clouddynasty.example',
      due_date: '2027-01-15',
      cadence: 'annual',
      status: 'open',
      created_at: '2026-12-24T11:00:00.000Z',
      fulfilled_at: null,
      fulfilled_evidence_id: null,
    },
  ];
}

export class RelayManager {
  private stateFile: string;
  private state: RelayStateData;

  constructor(storeRoot: string) {
    this.stateFile = path.join(path.resolve(storeRoot), 'relay_state.json');
    this.state = this.load();
  }

  private load(): RelayStateData {
    if (fs.existsSync(this.stateFile)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(this.stateFile, 'utf-8')) as RelayStateData;
        return {
          governance: parsed.governance ?? defaultGovernance(),
          requests: Array.isArray(parsed.requests) ? parsed.requests : [],
        };
      } catch {
        // Fall through to seeded defaults if relay_state.json is unreadable
      }
    }
    const seeded: RelayStateData = {
      governance: defaultGovernance(),
      requests: defaultRequests(),
    };
    this.save(seeded);
    return seeded;
  }

  private save(next: RelayStateData = this.state): void {
    writeFileAtomic(this.stateFile, JSON.stringify(next, null, 2));
  }

  reset(keepGovernance = true): void {
    this.state = {
      governance: keepGovernance ? this.state.governance : defaultGovernance(),
      requests: [],
    };
    this.save();
  }

  getGovernance(controlId: string): ControlGovernance {
    return (
      this.state.governance[controlId] ?? {
        control_id: controlId,
        owner: 'Unassigned',
        owner_email: '',
        cadence: 'quarterly',
        max_age_days: CADENCE_DAYS.quarterly,
      }
    );
  }

  updateGovernance(
    controlId: string,
    patch: { owner?: string; owner_email?: string; cadence?: ReviewCadence },
  ): ControlGovernance {
    const current = this.getGovernance(controlId);
    const cadence = patch.cadence && patch.cadence in CADENCE_DAYS ? patch.cadence : current.cadence;
    const updated: ControlGovernance = {
      control_id: controlId,
      owner: typeof patch.owner === 'string' && patch.owner.trim() ? patch.owner.trim() : current.owner,
      owner_email:
        typeof patch.owner_email === 'string' ? patch.owner_email.trim() : current.owner_email,
      cadence,
      max_age_days: CADENCE_DAYS[cadence],
    };
    this.state.governance[controlId] = updated;
    this.save();
    return updated;
  }

  listRequests(status?: string): RelayRequest[] {
    let items = [...this.state.requests];
    if (status === 'open' || status === 'fulfilled') {
      items = items.filter((r) => r.status === status);
    }
    return items.sort((a, b) => a.due_date.localeCompare(b.due_date));
  }

  getRequest(requestId: string): RelayRequest | undefined {
    return this.state.requests.find((r) => r.request_id === requestId);
  }

  createRequest(input: {
    control_ids: string[];
    evidence_type: string;
    title: string;
    instructions: string;
    owner: string;
    owner_email: string;
    due_date: string;
    cadence: ReviewCadence;
  }): RelayRequest {
    const request: RelayRequest = {
      request_id: `req-${randomUUID().slice(0, 8)}`,
      control_ids: input.control_ids,
      evidence_type: input.evidence_type,
      title: input.title,
      instructions: input.instructions,
      owner: input.owner,
      owner_email: input.owner_email,
      due_date: input.due_date,
      cadence: input.cadence in CADENCE_DAYS ? input.cadence : 'quarterly',
      status: 'open',
      created_at: utcNowIso(),
      fulfilled_at: null,
      fulfilled_evidence_id: null,
    };
    this.state.requests.unshift(request);
    this.save();
    return request;
  }

  fulfillRequest(requestId: string, evidenceId: string): RelayRequest | undefined {
    const req = this.getRequest(requestId);
    if (!req) return undefined;
    req.status = 'fulfilled';
    req.fulfilled_at = utcNowIso();
    req.fulfilled_evidence_id = evidenceId;
    this.save();
    return req;
  }

  deleteRequest(requestId: string): boolean {
    const before = this.state.requests.length;
    this.state.requests = this.state.requests.filter((r) => r.request_id !== requestId);
    if (this.state.requests.length !== before) {
      this.save();
      return true;
    }
    return false;
  }

  buildControlMatrix(registry: ControlRegistry, store: EvidenceStore): ControlMatrixRow[] {
    const allEvidence = store.listEvidence();
    const nowMs = Date.now();
    const openReqs = this.state.requests.filter((r) => r.status === 'open');

    return registry.listAll().map((control) => {
      const gov = this.getGovernance(control.id);
      const matching = allEvidence.filter((ev) => ev.control_ids.includes(control.id));
      const latest = matching.length > 0 ? matching[matching.length - 1] : null;
      const ageDays = latest
        ? Math.max(0, Math.floor((nowMs - new Date(latest.collected_at).getTime()) / 86_400_000))
        : null;

      let freshness: FreshnessState = 'missing';
      if (latest && ageDays !== null) {
        freshness = ageDays > gov.max_age_days ? 'aging' : 'current';
      }

      const openCount = openReqs.filter((r) => r.control_ids.includes(control.id)).length;

      return {
        id: control.id,
        framework: control.framework,
        title: control.title,
        description: control.description,
        evidence_types: control.evidence_types,
        cross_mappings: control.cross_mappings ?? [],
        owner: gov.owner,
        owner_email: gov.owner_email,
        cadence: gov.cadence,
        max_age_days: gov.max_age_days,
        evidence_count: matching.length,
        latest_evidence_id: latest?.evidence_id ?? null,
        latest_collected_at: latest?.collected_at ?? null,
        latest_title: latest?.title ?? null,
        latest_version: latest?.version ?? null,
        age_days: ageDays,
        freshness,
        open_requests: openCount,
      };
    });
  }
}

/** Independently verify any exported chain.json object without trusting the local store. */
export function verifySerializedPackage(raw: unknown): PackageVerificationResult {
  const errors: string[] = [];
  if (!raw || typeof raw !== 'object') {
    return {
      valid: false,
      chain_entries_count: 0,
      objects_count: 0,
      chain_integrity: false,
      signatures_valid: false,
      payload_integrity: false,
      tip: null,
      errors: ['Package must be a JSON object'],
      entries: [],
    };
  }

  const root = raw as Record<string, unknown>;
  // Accept either { chain: { chain: [...], objects: {...} } } (full audit package)
  // or { chain: [...], objects: {...} } (standalone chain.json)
  const target =
    root.chain && typeof root.chain === 'object' && !Array.isArray(root.chain)
      ? (root.chain as Record<string, unknown>)
      : root;

  if (!Array.isArray(target.chain)) {
    return {
      valid: false,
      chain_entries_count: 0,
      objects_count: 0,
      chain_integrity: false,
      signatures_valid: false,
      payload_integrity: false,
      tip: null,
      errors: ['Missing "chain" array in JSON package'],
      entries: [],
    };
  }

  const rawEntries = target.chain as HashChainEntry[];
  const rawObjects =
    target.objects && typeof target.objects === 'object' && !Array.isArray(target.objects)
      ? (target.objects as Record<string, Record<string, unknown>>)
      : {};

  const objectsByChainHash = new Map<string, EvidenceObject>();
  for (const rawObj of Object.values(rawObjects)) {
    try {
      const obj = EvidenceObject.fromDict(rawObj as never);
      if (obj.chain_hash) {
        objectsByChainHash.set(obj.chain_hash, obj);
      }
    } catch {
      errors.push('Failed to parse one or more evidence objects');
    }
  }

  const verifier = new Signer();
  let chainIntegrity = true;
  let signaturesValid = true;
  let payloadIntegrity = true;
  const entries: PackageVerificationEntry[] = [];

  for (let i = 0; i < rawEntries.length; i += 1) {
    const entry = rawEntries[i];
    const expectedPrev = i > 0 ? rawEntries[i - 1].chain_hash : '0'.repeat(64);
    const prevValid = entry.prev_hash === expectedPrev;
    const recomputed = sha256Bytes(
      Buffer.from(`${entry.prev_hash}|${entry.payload_hash}|${entry.timestamp}`, 'utf-8'),
    );
    const hashValid = recomputed === entry.chain_hash;

    if (!prevValid) {
      chainIntegrity = false;
      errors.push(`Entry #${entry.index ?? i}: previous hash link mismatch`);
    }
    if (!hashValid) {
      chainIntegrity = false;
      errors.push(`Entry #${entry.index ?? i}: chain hash mismatch`);
    }

    const obj = objectsByChainHash.get(entry.chain_hash) ?? null;
    let payloadMatches: boolean | null = null;
    let sigValid: boolean | null = null;

    if (obj) {
      const recomputedPayload = sha256Bytes(canonicalJson(obj.payloadForHash()));
      payloadMatches = recomputedPayload === entry.payload_hash;
      if (!payloadMatches) {
        payloadIntegrity = false;
        errors.push(`Entry #${entry.index ?? i} (${obj.title}): payload hash mismatch`);
      }
      const signedMaterial = Buffer.from(`${obj.chain_hash}|${recomputedPayload}`, 'utf-8');
      sigValid = verifier.verify(signedMaterial, obj.signature ?? '', obj.public_key);
      if (!sigValid) {
        signaturesValid = false;
        errors.push(`Entry #${entry.index ?? i} (${obj.title}): invalid Ed25519 signature`);
      }
    }

    entries.push({
      index: String(entry.index ?? i),
      chain_hash_valid: hashValid,
      prev_hash_valid: prevValid,
      chain_hash: entry.chain_hash,
      payload_hash: entry.payload_hash,
      timestamp: entry.timestamp,
      evidence_id: obj?.evidence_id ?? null,
      title: obj?.title ?? null,
      payload_matches_chain: payloadMatches,
      signature_valid: sigValid,
    });
  }

  // Also verify any objects not attached to a chain entry
  for (const rawObj of Object.values(rawObjects)) {
    const chainHash = typeof rawObj.chain_hash === 'string' ? rawObj.chain_hash : '';
    if (!entries.some((e) => e.chain_hash === chainHash)) {
      payloadIntegrity = false;
      errors.push(`Orphan evidence object not present in hash chain: ${String(rawObj.evidence_id ?? 'unknown')}`);
    }
  }

  const hc = HashChain.fromDict(rawEntries);
  const valid = chainIntegrity && signaturesValid && payloadIntegrity && hc.verify();

  return {
    valid,
    chain_entries_count: rawEntries.length,
    objects_count: Object.keys(rawObjects).length,
    chain_integrity: chainIntegrity,
    signatures_valid: signaturesValid,
    payload_integrity: payloadIntegrity,
    tip: hc.tip(),
    errors,
    entries,
  };
}
