/**
 * Core evidence objects, chain and store.
 */

import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import { ControlRegistry } from './controls.ts';
import {
  HashChain,
  Signer,
  canonicalJson,
  sha256Bytes,
  sha256File,
  utcNowIso,
  type HashChainEntry,
} from './crypto.ts';

export interface EvidenceObjectData {
  evidence_id: string;
  control_ids: string[];
  evidence_type: string;
  title: string;
  description: string;
  content_hash: string;
  content_size: number;
  source: string;
  collector: string;
  collected_at: string;
  metadata?: Record<string, unknown>;
  chain_hash?: string | null;
  previous_chain_hash?: string | null;
  signature?: string | null;
  public_key?: string | null;
  version?: string;
}

export interface SerializedChain {
  chain: HashChainEntry[];
  objects: Record<string, Required<EvidenceObjectData>>;
  public_key: string;
}

export interface VerificationResult {
  chain_integrity: boolean;
  signatures_valid: boolean;
  content_integrity: boolean;
  tip: string | null;
  count: number;
  details: string[];
  overall: boolean;
}

export interface AuditReport {
  generated_at: string;
  brand: string;
  tagline: string;
  verification: VerificationResult;
  controls_covered: string[];
  evidence_count: number;
}

export interface AuditPackage {
  chain: SerializedChain;
  audit_report: AuditReport;
}

const SAFE_ID_PATTERN = /^[a-zA-Z0-9_-]+$/;

/**
 * Single immutable evidence unit.
 * Content is never mutated after creation; only metadata + chain linkage is added.
 */
export class EvidenceObject {
  evidence_id: string;
  control_ids: string[];
  evidence_type: string;
  title: string;
  description: string;
  content_hash: string;
  content_size: number;
  source: string;
  collector: string;
  collected_at: string;
  metadata: Record<string, unknown>;
  chain_hash: string | null;
  previous_chain_hash: string | null;
  signature: string | null;
  public_key: string | null;
  version: string;

  constructor(data: EvidenceObjectData) {
    this.evidence_id = data.evidence_id;
    this.control_ids = [...data.control_ids];
    this.evidence_type = data.evidence_type;
    this.title = data.title;
    this.description = data.description;
    this.content_hash = data.content_hash;
    this.content_size = data.content_size;
    this.source = data.source;
    this.collector = data.collector;
    this.collected_at = data.collected_at;
    this.metadata = data.metadata ? { ...data.metadata } : {};
    this.chain_hash = data.chain_hash ?? null;
    this.previous_chain_hash = data.previous_chain_hash ?? null;
    this.signature = data.signature ?? null;
    this.public_key = data.public_key ?? null;
    this.version = data.version ?? '1.0';
  }

  payloadForHash(): Record<string, unknown> {
    return {
      evidence_id: this.evidence_id,
      control_ids: [...this.control_ids].sort(),
      evidence_type: this.evidence_type,
      title: this.title,
      description: this.description,
      content_hash: this.content_hash,
      content_size: this.content_size,
      source: this.source,
      collector: this.collector,
      collected_at: this.collected_at,
      metadata: this.metadata,
      version: this.version,
    };
  }

  computePayloadHash(): string {
    return sha256Bytes(canonicalJson(this.payloadForHash()));
  }

  toDict(): Required<EvidenceObjectData> {
    return {
      evidence_id: this.evidence_id,
      control_ids: [...this.control_ids],
      evidence_type: this.evidence_type,
      title: this.title,
      description: this.description,
      content_hash: this.content_hash,
      content_size: this.content_size,
      source: this.source,
      collector: this.collector,
      collected_at: this.collected_at,
      metadata: { ...this.metadata },
      chain_hash: this.chain_hash,
      previous_chain_hash: this.previous_chain_hash,
      signature: this.signature,
      public_key: this.public_key,
      version: this.version,
    };
  }

  static fromDict(data: EvidenceObjectData): EvidenceObject {
    return new EvidenceObject(data);
  }
}

/** Manages the global append-only hash chain of evidence. */
export class EvidenceChain {
  hashChain: HashChain;
  signer: Signer;
  objects: Map<string, EvidenceObject>;

  constructor(signer?: Signer) {
    this.hashChain = new HashChain();
    this.signer = signer ?? new Signer();
    this.objects = new Map();
  }

  add(obj: EvidenceObject): EvidenceObject {
    const payloadHash = obj.computePayloadHash();
    const prev = this.hashChain.tip();
    const chainHash = this.hashChain.append(payloadHash, obj.collected_at);
    obj.previous_chain_hash = prev;
    obj.chain_hash = chainHash;

    // Sign the chain tip + payload
    const toSign = Buffer.from(`${chainHash}|${payloadHash}`, 'utf-8');
    obj.signature = this.signer.sign(toSign);
    obj.public_key = this.signer.publicKeyHex();

    this.objects.set(obj.evidence_id, obj);
    return obj;
  }

  verify(): boolean {
    if (!this.hashChain.verify()) {
      return false;
    }
    for (const obj of this.objects.values()) {
      const toSign = Buffer.from(`${obj.chain_hash}|${obj.computePayloadHash()}`, 'utf-8');
      if (!this.signer.verify(toSign, obj.signature ?? '', obj.public_key)) {
        return false;
      }
    }
    return true;
  }

  tip(): string | null {
    return this.hashChain.tip();
  }

  toDict(): SerializedChain {
    const objects: Record<string, Required<EvidenceObjectData>> = {};
    for (const [k, v] of this.objects.entries()) {
      objects[k] = v.toDict();
    }
    return {
      chain: this.hashChain.toDict(),
      objects,
      public_key: this.signer.publicKeyHex(),
    };
  }

  static fromDict(data: SerializedChain, signer?: Signer): EvidenceChain {
    const chain = new EvidenceChain(signer);
    chain.hashChain = HashChain.fromDict(data.chain ?? []);
    chain.objects = new Map();
    for (const [k, v] of Object.entries(data.objects ?? {})) {
      chain.objects.set(k, EvidenceObject.fromDict(v));
    }
    return chain;
  }
}

export interface IngestOptions {
  controlIds: string[];
  evidenceType: string;
  title: string;
  description?: string;
  source?: string;
  collector?: string;
  metadata?: Record<string, unknown>;
}

/**
 * Persistent store for evidence objects + chain.
 * Uses simple JSON + content files for portability and auditability.
 */
export class EvidenceStore {
  root: string;
  contentDir: string;
  metaDir: string;
  chainFile: string;
  registry: ControlRegistry;
  signer: Signer;
  chain: EvidenceChain;

  constructor(root: string, signer?: Signer) {
    this.root = path.resolve(root);
    this.contentDir = path.join(this.root, 'content');
    this.metaDir = path.join(this.root, 'meta');
    this.chainFile = path.join(this.root, 'chain.json');
    fs.mkdirSync(this.contentDir, { recursive: true });
    fs.mkdirSync(this.metaDir, { recursive: true });
    this.registry = new ControlRegistry();
    this.signer = signer ?? new Signer();
    this.chain = new EvidenceChain(this.signer);
    this.load();
  }

  private load(): void {
    if (fs.existsSync(this.chainFile)) {
      const raw = fs.readFileSync(this.chainFile, 'utf-8');
      const data = JSON.parse(raw) as SerializedChain;
      this.chain = EvidenceChain.fromDict(data, this.signer);
    }
  }

  private save(): void {
    fs.writeFileSync(this.chainFile, JSON.stringify(this.chain.toDict(), null, 2), 'utf-8');
  }

  private safeContentPath(evidenceId: string): string | null {
    if (!SAFE_ID_PATTERN.test(evidenceId)) {
      return null;
    }
    const resolved = path.resolve(this.contentDir, evidenceId);
    if (!resolved.startsWith(this.contentDir + path.sep)) {
      return null;
    }
    return resolved;
  }

  ingestBytes(data: Buffer, options: IngestOptions): EvidenceObject {
    const contentHash = sha256Bytes(data);
    const size = data.length;
    const evidenceId = randomUUID();

    const dest = this.safeContentPath(evidenceId);
    if (!dest) {
      throw new Error('Generated invalid evidence ID');
    }
    fs.writeFileSync(dest, data);

    const obj = new EvidenceObject({
      evidence_id: evidenceId,
      control_ids: options.controlIds,
      evidence_type: options.evidenceType,
      title: options.title,
      description: options.description || options.title,
      content_hash: contentHash,
      content_size: size,
      source: options.source ?? 'manual',
      collector: options.collector ?? 'FileCollector',
      collected_at: utcNowIso(),
      metadata: options.metadata ?? {},
    });

    const chained = this.chain.add(obj);
    const metaPath = path.join(this.metaDir, `${evidenceId}.json`);
    fs.writeFileSync(metaPath, JSON.stringify(chained.toDict(), null, 2), 'utf-8');
    this.save();
    return chained;
  }

  ingestFile(filePath: string, options: IngestOptions): EvidenceObject {
    const resolved = path.resolve(filePath);
    if (!fs.existsSync(resolved)) {
      throw new Error(`File not found: ${filePath}`);
    }
    const data = fs.readFileSync(resolved);
    return this.ingestBytes(data, {
      ...options,
      source: options.source ?? filePath,
    });
  }

  readContent(evidenceId: string): Buffer | null {
    const contentPath = this.safeContentPath(evidenceId);
    if (!contentPath || !fs.existsSync(contentPath)) {
      return null;
    }
    return fs.readFileSync(contentPath);
  }

  listEvidence(controlId?: string | null): EvidenceObject[] {
    let objs = Array.from(this.chain.objects.values());
    if (controlId) {
      objs = objs.filter((o) => o.control_ids.includes(controlId));
    }
    return objs.sort((a, b) => a.collected_at.localeCompare(b.collected_at));
  }

  get(evidenceId: string): EvidenceObject | undefined {
    return this.chain.objects.get(evidenceId);
  }

  verifyAll(): VerificationResult {
    const chainOk = this.chain.hashChain.verify();
    let signaturesOk = true;
    let contentOk = true;
    const details: string[] = [];

    for (const [eid, obj] of this.chain.objects.entries()) {
      const contentPath = this.safeContentPath(eid);
      if (contentPath && fs.existsSync(contentPath)) {
        const actual = sha256File(contentPath);
        if (actual !== obj.content_hash) {
          contentOk = false;
          details.push(`content mismatch: ${eid}`);
        }
      } else {
        contentOk = false;
        details.push(`missing content: ${eid}`);
      }

      const toSign = Buffer.from(`${obj.chain_hash}|${obj.computePayloadHash()}`, 'utf-8');
      if (!this.signer.verify(toSign, obj.signature ?? '', obj.public_key)) {
        signaturesOk = false;
        details.push(`signature fail: ${eid}`);
      }
    }

    return {
      chain_integrity: chainOk,
      signatures_valid: signaturesOk,
      content_integrity: contentOk,
      tip: this.chain.tip(),
      count: this.chain.objects.size,
      details,
      overall: chainOk && signaturesOk && contentOk,
    };
  }

  buildAuditPackage(): AuditPackage {
    const controlsCovered = new Set<string>();
    for (const obj of this.chain.objects.values()) {
      for (const cid of obj.control_ids) {
        controlsCovered.add(cid);
      }
    }
    return {
      chain: this.chain.toDict(),
      audit_report: {
        generated_at: utcNowIso(),
        brand: 'Cloud Dynasty — EvidenceOps Relay',
        tagline: 'Beyond Boundaries. Beyond Time.',
        verification: this.verifyAll(),
        controls_covered: Array.from(controlsCovered).sort(),
        evidence_count: this.chain.objects.size,
      },
    };
  }

  exportAuditPackage(outPath: string): string {
    const resolved = path.resolve(outPath);
    fs.mkdirSync(resolved, { recursive: true });
    const pkg = this.buildAuditPackage();
    fs.writeFileSync(path.join(resolved, 'chain.json'), JSON.stringify(pkg.chain, null, 2), 'utf-8');
    fs.writeFileSync(
      path.join(resolved, 'audit_report.json'),
      JSON.stringify(pkg.audit_report, null, 2),
      'utf-8',
    );
    return resolved;
  }

  /** Reset the store with a fresh Ed25519 keypair and empty chain (maps to `evidenceops init`). */
  reset(): void {
    fs.rmSync(this.contentDir, { recursive: true, force: true });
    fs.rmSync(this.metaDir, { recursive: true, force: true });
    fs.mkdirSync(this.contentDir, { recursive: true });
    fs.mkdirSync(this.metaDir, { recursive: true });
    this.signer = new Signer();
    this.chain = new EvidenceChain(this.signer);
    this.save();
  }
}
