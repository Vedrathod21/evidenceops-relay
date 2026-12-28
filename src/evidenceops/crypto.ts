/**
 * Cryptographic primitives for immutable evidence chains.
 * SHA-256 content hashing + Merkle tree root + hash chaining + Ed25519 signatures.
 * Byte-for-byte compatible with the original Python EvidenceOps Relay store format.
 */

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomUUID,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

// ASN.1 DER SPKI prefix for a raw 32-byte Ed25519 public key (RFC 8410)
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export function utcNowIso(): string {
  return new Date().toISOString();
}

export function sha256Bytes(data: Buffer | string): string {
  return createHash('sha256').update(data).digest('hex');
}

const HASH_CHUNK_BYTES = 64 * 1024;

export function sha256File(filePath: string): string {
  const hash = createHash('sha256');
  const buf = Buffer.allocUnsafe(HASH_CHUNK_BYTES);
  const fd = fs.openSync(filePath, 'r');
  try {
    while (true) {
      const bytesRead = fs.readSync(fd, buf, 0, HASH_CHUNK_BYTES, null);
      if (bytesRead === 0) break;
      hash.update(buf.subarray(0, bytesRead));
    }
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest('hex');
}

/**
 * Atomic file write using temp-file + fsync + rename in the same directory
 * so a crash mid-write cannot corrupt chain.json or state files.
 */
export function writeFileAtomic(filePath: string, data: Buffer | string, mode?: number): void {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = path.join(dir, `.${path.basename(filePath)}.${randomUUID().slice(0, 8)}.tmp`);
  const buf = typeof data === 'string' ? Buffer.from(data, 'utf-8') : data;
  const fd = fs.openSync(tmpPath, 'w', mode ?? 0o644);
  try {
    fs.writeFileSync(fd, buf);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmpPath, filePath);
}

function sortJsonValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(sortJsonValue);
  }
  if (value !== null && typeof value === 'object') {
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      sorted[key] = sortJsonValue((value as Record<string, unknown>)[key]);
    }
    return sorted;
  }
  return value;
}

/** Deterministic JSON for hashing (mirrors Python json.dumps sort_keys=True, separators=(",", ":")). */
export function canonicalJson(obj: unknown): Buffer {
  return Buffer.from(JSON.stringify(sortJsonValue(obj)), 'utf-8');
}

/**
 * Compute a deterministic binary SHA-256 Merkle root over an ordered list of hex leaf hashes.
 * Uses domain separation prefixes (0x00 for leaves, 0x01 for internal nodes) to prevent second-preimage attacks.
 */
export function computeMerkleRoot(leafHashes: string[]): string | null {
  if (leafHashes.length === 0) {
    return null;
  }
  let level = leafHashes.map((leaf) => sha256Bytes(`00|${leaf}`));
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : left;
      next.push(sha256Bytes(`01|${left}|${right}`));
    }
    level = next;
  }
  return level[0];
}

export interface MerkleProofStep {
  position: 'left' | 'right';
  hash: string;
}

export interface MerkleProof {
  leaf_hash: string;
  leaf_index: number;
  tree_size: number;
  merkle_root: string;
  steps: MerkleProofStep[];
}

const HEX_64_PATTERN = /^[0-9a-f]{64}$/;

/**
 * Generate a domain-separated binary Merkle inclusion proof for the leaf at `index`.
 * Mirrors `computeMerkleRoot` exactly (`00|leaf`, `01|left|right`, odd duplication).
 */
export function computeMerkleProof(leafHashes: string[], index: number): MerkleProof | null {
  if (leafHashes.length === 0 || !Number.isInteger(index) || index < 0 || index >= leafHashes.length) {
    return null;
  }
  let level = leafHashes.map((leaf) => sha256Bytes(`00|${leaf}`));
  let cursor = index;
  const steps: MerkleProofStep[] = [];

  while (level.length > 1) {
    const isRight = cursor % 2 === 1;
    const siblingIndex = isRight ? cursor - 1 : cursor + 1 < level.length ? cursor + 1 : cursor;
    steps.push({
      position: isRight ? 'left' : 'right',
      hash: level[siblingIndex],
    });

    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : left;
      next.push(sha256Bytes(`01|${left}|${right}`));
    }
    level = next;
    cursor = Math.floor(cursor / 2);
  }

  return {
    leaf_hash: leafHashes[index],
    leaf_index: index,
    tree_size: leafHashes.length,
    merkle_root: level[0],
    steps,
  };
}

/**
 * Independently verify a Merkle inclusion proof in O(log n) steps without needing other leaves.
 */
export function verifyMerkleProof(proof: unknown): {
  valid: boolean;
  computed_root: string | null;
  expected_root: string | null;
  error?: string;
} {
  if (!proof || typeof proof !== 'object' || Array.isArray(proof)) {
    return { valid: false, computed_root: null, expected_root: null, error: 'Proof must be a JSON object' };
  }
  const obj = proof as Record<string, unknown>;
  const leafHash = typeof obj.leaf_hash === 'string' ? obj.leaf_hash : '';
  const expectedRoot = typeof obj.merkle_root === 'string' ? obj.merkle_root : '';
  const steps = obj.steps;

  if (!HEX_64_PATTERN.test(leafHash) || !HEX_64_PATTERN.test(expectedRoot)) {
    return {
      valid: false,
      computed_root: null,
      expected_root: expectedRoot || null,
      error: 'leaf_hash and merkle_root must be 64-character lowercase SHA-256 hex strings',
    };
  }
  if (!Array.isArray(steps) || steps.length > 64) {
    return {
      valid: false,
      computed_root: null,
      expected_root: expectedRoot,
      error: 'steps must be an array with at most 64 entries',
    };
  }

  let current = sha256Bytes(`00|${leafHash}`);
  for (const rawStep of steps) {
    if (!rawStep || typeof rawStep !== 'object' || Array.isArray(rawStep)) {
      return {
        valid: false,
        computed_root: null,
        expected_root: expectedRoot,
        error: 'Each proof step must be an object',
      };
    }
    const step = rawStep as Record<string, unknown>;
    const position = step.position;
    const siblingHash = typeof step.hash === 'string' ? step.hash : '';
    if ((position !== 'left' && position !== 'right') || !HEX_64_PATTERN.test(siblingHash)) {
      return {
        valid: false,
        computed_root: null,
        expected_root: expectedRoot,
        error: 'Invalid proof step position or hash',
      };
    }
    current =
      position === 'left'
        ? sha256Bytes(`01|${siblingHash}|${current}`)
        : sha256Bytes(`01|${current}|${siblingHash}`);
  }

  return {
    valid: current === expectedRoot,
    computed_root: current,
    expected_root: expectedRoot,
    ...(current === expectedRoot ? {} : { error: 'Computed Merkle root does not match expected root' }),
  };
}

export interface HashChainEntry {
  index: string;
  prev_hash: string;
  payload_hash: string;
  timestamp: string;
  chain_hash: string;
}

/**
 * Simple append-only hash chain.
 * Each entry = H( previous_hash || current_payload_hash || timestamp )
 */
export class HashChain {
  entries: HashChainEntry[];

  constructor() {
    this.entries = [];
  }

  append(payloadHash: string, timestamp?: string): string {
    const ts = timestamp ?? utcNowIso();
    const prev =
      this.entries.length > 0
        ? this.entries[this.entries.length - 1].chain_hash
        : '0'.repeat(64);
    const material = Buffer.from(`${prev}|${payloadHash}|${ts}`, 'utf-8');
    const chainHash = sha256Bytes(material);
    this.entries.push({
      index: String(this.entries.length),
      prev_hash: prev,
      payload_hash: payloadHash,
      timestamp: ts,
      chain_hash: chainHash,
    });
    return chainHash;
  }

  verify(): boolean {
    if (this.entries.length === 0) {
      return true;
    }
    for (let i = 0; i < this.entries.length; i += 1) {
      const entry = this.entries[i];
      const expectedPrev = i > 0 ? this.entries[i - 1].chain_hash : '0'.repeat(64);
      if (entry.prev_hash !== expectedPrev) {
        return false;
      }
      const material = Buffer.from(
        `${entry.prev_hash}|${entry.payload_hash}|${entry.timestamp}`,
        'utf-8',
      );
      if (sha256Bytes(material) !== entry.chain_hash) {
        return false;
      }
    }
    return true;
  }

  merkleRoot(): string | null {
    return computeMerkleRoot(this.entries.map((entry) => entry.chain_hash));
  }

  tip(): string | null {
    return this.entries.length > 0 ? this.entries[this.entries.length - 1].chain_hash : null;
  }

  toDict(): HashChainEntry[] {
    return this.entries.map((entry) => ({ ...entry }));
  }

  static fromDict(data: HashChainEntry[]): HashChain {
    const hc = new HashChain();
    hc.entries = data.map((entry) => ({ ...entry }));
    return hc;
  }
}

/** Ed25519 signer for evidence attestation. */
export class Signer {
  private privateKey: KeyObject;
  private publicKey: KeyObject;

  constructor(privateKey?: KeyObject) {
    if (privateKey) {
      this.privateKey = privateKey;
      this.publicKey = createPublicKey(privateKey);
    } else {
      const pair = generateKeyPairSync('ed25519');
      this.privateKey = pair.privateKey;
      this.publicKey = pair.publicKey;
    }
  }

  get publicKeyBytes(): Buffer {
    const spki = this.publicKey.export({ type: 'spki', format: 'der' });
    return spki.subarray(spki.length - 32);
  }

  publicKeyHex(): string {
    return this.publicKeyBytes.toString('hex');
  }

  keyFingerprint(): string {
    return sha256Bytes(this.publicKeyHex()).slice(0, 16);
  }

  sign(data: Buffer): string {
    return cryptoSign(null, data, this.privateKey).toString('hex');
  }

  verify(data: Buffer, signatureHex: string, publicKeyHex?: string | null): boolean {
    try {
      if (!signatureHex || signatureHex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(signatureHex)) {
        return false;
      }
      const sig = Buffer.from(signatureHex, 'hex');
      let pub = this.publicKey;
      if (publicKeyHex) {
        if (publicKeyHex.length !== 64 || !/^[0-9a-fA-F]+$/.test(publicKeyHex)) {
          return false;
        }
        const rawKey = Buffer.from(publicKeyHex, 'hex');
        const spkiDer = Buffer.concat([ED25519_SPKI_PREFIX, rawKey]);
        pub = createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
      }
      return cryptoVerify(null, data, pub, sig);
    } catch {
      return false;
    }
  }

  exportPrivatePem(): string {
    return this.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString('utf-8');
  }

  static fromPrivatePem(pem: string | Buffer): Signer {
    const key = createPrivateKey(pem);
    return new Signer(key);
  }
}
