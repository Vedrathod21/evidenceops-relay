/**
 * EvidenceOps Relay
 * Cloud Dynasty × Infinity Dynasty
 * Immutable, auditor-grade evidence collection & verification
 */

export const VERSION = '1.0.0';
export const BRAND = 'Cloud Dynasty';
export const TAGLINE = 'Beyond Boundaries. Beyond Time.';

export { EvidenceObject, EvidenceChain, EvidenceStore } from './core.ts';
export { HashChain, Signer } from './crypto.ts';
export { ControlRegistry } from './controls.ts';
export { FileCollector, MetadataCollector } from './collectors.ts';
export { verifyChain, verifyEvidence } from './verify.ts';
