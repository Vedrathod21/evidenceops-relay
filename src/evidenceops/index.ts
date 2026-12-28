/**
 * EvidenceOps Relay
 * Cloud Dynasty × Infinity Dynasty
 * Immutable, auditor-grade evidence collection & verification
 */

export const VERSION = '1.6.0';
export const BRAND = 'Cloud Dynasty';
export const TAGLINE = 'Beyond Boundaries. Beyond Time.';

export { EvidenceObject, EvidenceChain, EvidenceStore } from './core.ts';
export {
  HashChain,
  Signer,
  computeMerkleProof,
  computeMerkleRoot,
  sha256File,
  verifyMerkleProof,
  writeFileAtomic,
} from './crypto.ts';
export { KeyManager } from './keys.ts';
export { ActivityLog } from './activity.ts';
export { ControlRegistry } from './controls.ts';
export { CollectorRegistry, FileCollector, MetadataCollector } from './collectors.ts';
export { EvidenceLifecycleManager } from './lifecycle.ts';
export { AlertEngine } from './alerts.ts';
export {
  BACKUP_FORMAT,
  buildBackupBundle,
  restoreBackupBundle,
  verifyBackupBundle,
} from './backup.ts';
export { buildExecutiveReportHtml } from './report.ts';
export { RelayManager, verifySerializedPackage } from './relay.ts';
export { RiskManager } from './risk.ts';
export { AuditManager } from './audit.ts';
export { analyzeDraftArtifact, buildGapRecommendations } from './intelligence.ts';
export { verifyChain, verifyEvidence } from './verify.ts';
