/**
 * Core evidence objects, chain and store.
 * P0 hardened: atomic writes, chain-to-object consistency verification,
 * Merkle root commitment, duplicate detection, and persistent Ed25519 key registry.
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
  writeFileAtomic,
  type HashChainEntry,
} from './crypto.ts';
import { KeyManager } from './keys.ts';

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
  chain_object_consistency: boolean;
  signatures_valid: boolean;
  content_integrity: boolean;
  no_revoked_keys: boolean;
  merkle_root: string | null;
  tip: string | null;
  count: number;
  details: string[];
  warnings: string[];
  overall: boolean;
}

export interface AuditReport {
  generated_at: string;
  brand: string;
  tagline: string;
  verification: VerificationResult;
  controls_covered: string[];
  evidence_count: number;
  merkle_root: string | null;
  public_keys: Array<{
    key_id: string;
    public_key: string;
    label: string;
    status: string;
  }>;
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

  setSigner(signer: Signer): void {
    this.signer = signer;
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
    const entriesByHash = new Map<string, HashChainEntry>();
    for (const entry of this.hashChain.entries) {
      entriesByHash.set(entry.chain_hash, entry);
    }
    const seenChainHashes = new Set<string>();
    for (const obj of this.objects.values()) {
      if (!obj.chain_hash || seenChainHashes.has(obj.chain_hash)) {
        return false;
      }
      seenChainHashes.add(obj.chain_hash);
      const entry = entriesByHash.get(obj.chain_hash);
      const payloadHash = obj.computePayloadHash();
      if (!entry || entry.payload_hash !== payloadHash) {
        return false;
      }
      const expectedPrev = entry.prev_hash === '0'.repeat(64) ? null : entry.prev_hash;
      if ((obj.previous_chain_hash ?? null) !== expectedPrev) {
        return false;
      }
      const toSign = Buffer.from(`${obj.chain_hash}|${payloadHash}`, 'utf-8');
      if (!this.signer.verify(toSign, obj.signature ?? '', obj.public_key)) {
        return false;
      }
    }
    return this.objects.size === this.hashChain.entries.length;
  }

  tip(): string | null {
    return this.hashChain.tip();
  }

  merkleRoot(): string | null {
    return this.hashChain.merkleRoot();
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
  version?: string;
}

/**
 * Persistent store for evidence objects + chain with atomic disk writes and persistent key management.
 */
export class EvidenceStore {
  root: string;
  contentDir: string;
  metaDir: string;
  chainFile: string;
  registry: ControlRegistry;
  keyManager: KeyManager;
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

    const loadedChainData = this.readChainData();
    const existingPublicKeys: string[] = [];
    if (loadedChainData) {
      for (const obj of Object.values(loadedChainData.objects ?? {})) {
        if (obj.public_key) existingPublicKeys.push(obj.public_key);
      }
    }

    this.keyManager = new KeyManager(this.root, existingPublicKeys);
    this.signer = signer ?? this.keyManager.getActiveSigner();
    this.chain = loadedChainData
      ? EvidenceChain.fromDict(loadedChainData, this.signer)
      : new EvidenceChain(this.signer);
  }

  private readChainData(): SerializedChain | null {
    if (!fs.existsSync(this.chainFile)) return null;
    const raw = fs.readFileSync(this.chainFile, 'utf-8');
    return JSON.parse(raw) as SerializedChain;
  }

  private save(): void {
    writeFileAtomic(this.chainFile, JSON.stringify(this.chain.toDict(), null, 2));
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

  syncSignerFromKeyManager(): void {
    this.signer = this.keyManager.getActiveSigner();
    this.chain.setSigner(this.signer);
  }

  findByContentHash(contentHash: string): EvidenceObject[] {
    return this.listEvidence().filter((obj) => obj.content_hash === contentHash);
  }

  ingestBytes(data: Buffer, options: IngestOptions): EvidenceObject {
    const contentHash = sha256Bytes(data);
    const size = data.length;
    const evidenceId = randomUUID();

    const dest = this.safeContentPath(evidenceId);
    if (!dest) {
      throw new Error('Generated invalid evidence ID');
    }
    writeFileAtomic(dest, data);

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
      version: options.version ?? '1.0',
    });

    const chained = this.chain.add(obj);
    const metaPath = path.join(this.metaDir, `${evidenceId}.json`);
    writeFileAtomic(metaPath, JSON.stringify(chained.toDict(), null, 2));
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
    let consistencyOk = true;
    let signaturesOk = true;
    let contentOk = true;
    let noRevokedKeys = true;
    const details: string[] = [];
    const warnings: string[] = [];

    if (!chainOk) {
      details.push('hash chain link integrity check failed');
    }

    const revokedKeys = this.keyManager.getRevokedPublicKeys();
    const entriesByHash = new Map<string, HashChainEntry>();
    for (const entry of this.chain.hashChain.entries) {
      if (entriesByHash.has(entry.chain_hash)) {
        consistencyOk = false;
        details.push(`duplicate chain hash entry: ${entry.chain_hash.slice(0, 12)}`);
      }
      entriesByHash.set(entry.chain_hash, entry);
    }

    const boundChainHashes = new Set<string>();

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

      const payloadHash = obj.computePayloadHash();
      if (!obj.chain_hash) {
        consistencyOk = false;
        details.push(`missing chain_hash binding: ${eid}`);
      } else if (boundChainHashes.has(obj.chain_hash)) {
        consistencyOk = false;
        details.push(`duplicate chain_hash binding: ${eid}`);
      } else {
        boundChainHashes.add(obj.chain_hash);
        const entry = entriesByHash.get(obj.chain_hash);
        if (!entry) {
          consistencyOk = false;
          details.push(`orphan evidence object not in hash chain: ${eid}`);
        } else {
          if (entry.payload_hash !== payloadHash) {
            consistencyOk = false;
            details.push(`payload hash mismatch against chain entry: ${eid}`);
          }
          const expectedPrev = entry.prev_hash === '0'.repeat(64) ? null : entry.prev_hash;
          if ((obj.previous_chain_hash ?? null) !== expectedPrev) {
            consistencyOk = false;
            details.push(`previous_chain_hash mismatch: ${eid}`);
          }
        }
      }

      const toSign = Buffer.from(`${obj.chain_hash}|${payloadHash}`, 'utf-8');
      if (!this.signer.verify(toSign, obj.signature ?? '', obj.public_key)) {
        signaturesOk = false;
        details.push(`signature fail: ${eid}`);
      }

      if (obj.public_key && revokedKeys.has(obj.public_key)) {
        noRevokedKeys = false;
        warnings.push(`signed by revoked key: ${eid}`);
      }
    }

    // Check for chain entries without a matching evidence object
    for (const entry of this.chain.hashChain.entries) {
      if (!boundChainHashes.has(entry.chain_hash)) {
        consistencyOk = false;
        details.push(`dangling chain entry without object: #${entry.index}`);
      }
    }

    return {
      chain_integrity: chainOk,
      chain_object_consistency: consistencyOk,
      signatures_valid: signaturesOk,
      content_integrity: contentOk,
      no_revoked_keys: noRevokedKeys,
      merkle_root: this.chain.merkleRoot(),
      tip: this.chain.tip(),
      count: this.chain.objects.size,
      details,
      warnings,
      overall: chainOk && consistencyOk && signaturesOk && contentOk,
    };
  }

  buildAuditPackage(): AuditPackage {
    const controlsCovered = new Set<string>();
    for (const obj of this.chain.objects.values()) {
      for (const cid of obj.control_ids) {
        controlsCovered.add(cid);
      }
    }
    const verification = this.verifyAll();
    return {
      chain: this.chain.toDict(),
      audit_report: {
        generated_at: utcNowIso(),
        brand: 'Cloud Dynasty — EvidenceOps Relay',
        tagline: 'Beyond Boundaries. Beyond Time.',
        verification,
        controls_covered: Array.from(controlsCovered).sort(),
        evidence_count: this.chain.objects.size,
        merkle_root: verification.merkle_root,
        public_keys: this.keyManager.listPublicKeys().map((k) => ({
          key_id: k.key_id,
          public_key: k.public_key,
          label: k.label,
          status: k.status,
        })),
      },
    };
  }

  exportAuditPackage(outPath: string): string {
    const resolved = path.resolve(outPath);
    fs.mkdirSync(resolved, { recursive: true });
    const pkg = this.buildAuditPackage();
    writeFileAtomic(path.join(resolved, 'chain.json'), JSON.stringify(pkg.chain, null, 2));
    writeFileAtomic(
      path.join(resolved, 'audit_report.json'),
      JSON.stringify(pkg.audit_report, null, 2),
    );
    return resolved;
  }

  /** Reset the store with a rotated Ed25519 key and empty chain (maps to `evidenceops init`). */
  reset(): void {
    fs.rmSync(this.contentDir, { recursive: true, force: true });
    fs.rmSync(this.metaDir, { recursive: true, force: true });
    fs.mkdirSync(this.contentDir, { recursive: true });
    fs.mkdirSync(this.metaDir, { recursive: true });
    this.keyManager.rotate('Initial Store Key');
    this.signer = this.keyManager.getActiveSigner();
    this.chain = new EvidenceChain(this.signer);
    this.save();
  }
}
