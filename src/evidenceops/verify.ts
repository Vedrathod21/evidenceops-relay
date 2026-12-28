/**
 * Standalone verification helpers for auditors.
 */

import { EvidenceStore, type VerificationResult } from './core.ts';
import { sha256Bytes } from './crypto.ts';

export interface EvidenceVerificationResult {
  found: boolean;
  evidence_id?: string;
  content_integrity?: boolean;
  signature_valid?: boolean;
  chain_hash?: string | null;
  controls?: string[];
}

export function verifyChain(storePath: string): VerificationResult {
  const store = new EvidenceStore(storePath);
  return store.verifyAll();
}

export function verifyEvidence(
  storePath: string,
  evidenceId: string,
): EvidenceVerificationResult {
  const store = new EvidenceStore(storePath);
  const obj = store.get(evidenceId);
  if (!obj) {
    return { found: false };
  }
  const content = store.readContent(evidenceId);
  const contentOk = content !== null && sha256Bytes(content) === obj.content_hash;
  const toSign = Buffer.from(`${obj.chain_hash}|${obj.computePayloadHash()}`, 'utf-8');
  const sigOk = store.signer.verify(toSign, obj.signature ?? '', obj.public_key);
  return {
    found: true,
    evidence_id: evidenceId,
    content_integrity: contentOk,
    signature_valid: sigOk,
    chain_hash: obj.chain_hash,
    controls: obj.control_ids,
  };
}
