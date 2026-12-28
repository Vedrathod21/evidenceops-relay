/**
 * Cryptographic primitives for immutable evidence chains.
 * SHA-256 content hashing + hash chaining + optional Ed25519 signatures.
 * Byte-for-byte compatible with the original Python EvidenceOps Relay store format.
 */

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from 'node:crypto';
import fs from 'node:fs';

// ASN.1 DER SPKI prefix for a raw 32-byte Ed25519 public key (RFC 8410)
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export function utcNowIso(): string {
  return new Date().toISOString();
}

export function sha256Bytes(data: Buffer | string): string {
  return createHash('sha256').update(data).digest('hex');
}

export function sha256File(filePath: string): string {
  const data = fs.readFileSync(filePath);
  return sha256Bytes(data);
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
