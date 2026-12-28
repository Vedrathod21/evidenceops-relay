/**
 * Local, deterministic Compliance Intelligence Engine.
 * Runs 100% inside the server with ZERO external API calls so confidential
 * evidence is never transmitted outside the EvidenceOps boundary.
 * Suggestions always require human review and never modify signed evidence.
 */

import type { ControlRegistry } from './controls.ts';
import type { EvidenceStore } from './core.ts';
import { sha256Bytes } from './crypto.ts';
import type { ControlMatrixRow } from './relay.ts';

export interface AnalysisFinding {
  kind: 'control_suggestion' | 'quality_check' | 'duplicate_warning' | 'classification';
  severity: 'info' | 'warning';
  confidence: 'high' | 'medium';
  title: string;
  explanation: string;
  suggested_controls: string[];
  suggested_evidence_type: string | null;
  requires_human_review: true;
}

export interface ArtifactAnalysisResult {
  engine: 'local-deterministic-v1';
  external_calls_made: false;
  content_hash: string;
  duplicate_of: Array<{ evidence_id: string; title: string; collected_at: string }>;
  suggested_controls: string[];
  suggested_evidence_type: string;
  findings: AnalysisFinding[];
}

export interface GapRecommendation {
  control_id: string;
  framework: string;
  title: string;
  owner: string;
  status: 'missing' | 'aging';
  recommended_evidence_types: string[];
  rationale: string;
  requires_human_review: true;
}

const KEYWORD_RULES: Array<{
  pattern: RegExp;
  controls: string[];
  evidenceType: string;
  label: string;
}> = [
  {
    pattern: /\b(policy|information security|approved by|ciso|acceptable use)\b/i,
    controls: ['A.5.1', 'CC6.1', 'A.5.10'],
    evidenceType: 'policy',
    label: 'Policy governance document',
  },
  {
    pattern: /\b(access review|privileged|mfa|users|identity|okta|rbac)\b/i,
    controls: ['CC6.2', 'A.8.2', 'CC6.1'],
    evidenceType: 'access_review',
    label: 'Access & identity review artifact',
  },
  {
    pattern: /\b(offboard|termination|deactivat|revok|access removal)\b/i,
    controls: ['CC6.3', 'A.8.2'],
    evidenceType: 'offboarding',
    label: 'Access removal / offboarding record',
  },
  {
    pattern: /\b(change request|cr-\d+|approver|change advisory|deployment|rollback)\b/i,
    controls: ['CC8.1', 'A.8.9'],
    evidenceType: 'change_request',
    label: 'Change management record',
  },
  {
    pattern: /\b(retention|audit log|siem|syslog|cloudtrail|archival|logging)\b/i,
    controls: ['A.8.15', 'CC7.1', 'CC7.2'],
    evidenceType: 'log',
    label: 'Security logging / retention artifact',
  },
  {
    pattern: /\b(anomaly|alert|monitoring|incident|detection|threshold)\b/i,
    controls: ['CC7.1', 'CC7.2', 'A.8.16'],
    evidenceType: 'monitoring_log',
    label: 'Continuous monitoring & anomaly artifact',
  },
];

export function analyzeDraftArtifact(
  buffer: Buffer,
  filename: string,
  store: EvidenceStore,
  registry: ControlRegistry,
): ArtifactAnalysisResult {
  const contentHash = sha256Bytes(buffer);
  const duplicates = store.findByContentHash(contentHash).map((o) => ({
    evidence_id: o.evidence_id,
    title: o.title,
    collected_at: o.collected_at,
  }));

  const isBinary = buffer.subarray(0, 4096).includes(0);
  const text = isBinary ? '' : buffer.toString('utf-8');
  const findings: AnalysisFinding[] = [];
  const controlSet = new Set<string>();
  let suggestedType = 'config';

  if (duplicates.length > 0) {
    findings.push({
      kind: 'duplicate_warning',
      severity: 'warning',
      confidence: 'high',
      title: 'Exact duplicate content already exists in chain',
      explanation: `SHA-256 ${contentHash.slice(0, 12)}… matches "${duplicates[0].title}". Consider referencing or superseding an updated version instead of re-ingesting an identical snapshot.`,
      suggested_controls: [],
      suggested_evidence_type: null,
      requires_human_review: true,
    });
  }

  for (const rule of KEYWORD_RULES) {
    if (rule.pattern.test(`${filename} ${text}`)) {
      for (const cid of rule.controls) {
        if (registry.get(cid)) controlSet.add(cid);
      }
      if (suggestedType === 'config') {
        suggestedType = rule.evidenceType;
      }
      findings.push({
        kind: 'control_suggestion',
        severity: 'info',
        confidence: 'medium',
        title: `Detected ${rule.label}`,
        explanation: `Matched domain indicators in artifact text/filename pointing to ${rule.controls.join(', ')}.`,
        suggested_controls: rule.controls,
        suggested_evidence_type: rule.evidenceType,
        requires_human_review: true,
      });
    }
  }

  if (/\.(png|jpe?g|webp|gif|bmp)$/i.test(filename)) {
    findings.push({
      kind: 'quality_check',
      severity: 'warning',
      confidence: 'high',
      title: 'Image screenshot detected',
      explanation:
        'Static screenshots are harder for auditors to independently verify. Prefer machine-readable CSV, JSON, config, or signed policy exports where available.',
      suggested_controls: [],
      suggested_evidence_type: null,
      requires_human_review: true,
    });
  } else if (text.length > 0 && text.trim().startsWith('{')) {
    try {
      JSON.parse(text);
      findings.push({
        kind: 'quality_check',
        severity: 'info',
        confidence: 'high',
        title: 'Valid structured JSON snapshot',
        explanation:
          'Artifact parses cleanly as structured JSON, suitable for deterministic canonical hashing and automated auditor review.',
        suggested_controls: [],
        suggested_evidence_type: null,
        requires_human_review: true,
      });
    } catch {
      findings.push({
        kind: 'quality_check',
        severity: 'warning',
        confidence: 'high',
        title: 'Malformed JSON detected',
        explanation: 'Content begins with "{" but fails JSON parsing. Verify the export is complete before signing.',
        suggested_controls: [],
        suggested_evidence_type: null,
        requires_human_review: true,
      });
    }
  }

  return {
    engine: 'local-deterministic-v1',
    external_calls_made: false,
    content_hash: contentHash,
    duplicate_of: duplicates,
    suggested_controls: Array.from(controlSet),
    suggested_evidence_type: suggestedType,
    findings,
  };
}

export function buildGapRecommendations(matrix: ControlMatrixRow[]): GapRecommendation[] {
  return matrix
    .filter((row) => row.freshness === 'missing' || row.freshness === 'aging')
    .map((row) => ({
      control_id: row.id,
      framework: row.framework,
      title: row.title,
      owner: row.owner,
      status: row.freshness === 'missing' ? 'missing' : 'aging',
      recommended_evidence_types: row.evidence_types,
      rationale:
        row.freshness === 'missing'
          ? `No signed evidence artifact is currently mapped to ${row.id}. Assign a collection request to ${row.owner} for ${row.evidence_types.join(' / ')}.`
          : `Latest evidence is ${row.age_days ?? 0} days old, exceeding the ${row.max_age_days}-day ${row.cadence} cadence window.`,
      requires_human_review: true,
    }));
}
