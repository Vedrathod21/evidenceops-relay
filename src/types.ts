export type ReviewCadence = 'continuous' | 'monthly' | 'quarterly' | 'annual';
export type RequestStatus = 'open' | 'fulfilled';
export type FreshnessState = 'current' | 'aging' | 'missing';

export type KeyStatus = 'active' | 'retired' | 'revoked' | 'external_legacy';
export type RiskStatus = 'open' | 'mitigating' | 'accepted' | 'closed';
export type RiskSeverity = 'low' | 'medium' | 'high' | 'critical';
export type AuditStatus = 'planning' | 'fieldwork' | 'review' | 'completed';
export type FindingSeverity = 'observation' | 'low' | 'medium' | 'high';
export type FindingStatus = 'open' | 'in_progress' | 'remediated' | 'accepted';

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

export interface CrossFrameworkRef {
  framework: 'NIST_CSF' | 'CIS' | 'GDPR' | 'HIPAA' | 'PCI_DSS';
  reference: string;
  note: string;
}

export type LifecycleStatus = 'pending_review' | 'approved' | 'needs_update' | 'archived';

export interface ReviewHistoryEntry {
  timestamp: string;
  reviewer: string;
  status: LifecycleStatus;
  note: string;
}

export interface EvidenceLifecycleRecord {
  evidence_id: string;
  category: string;
  tags: string[];
  owner: string;
  expires_at: string | null;
  retention_policy: string;
  status: LifecycleStatus;
  archived: boolean;
  updated_at: string;
  review_history: ReviewHistoryEntry[];
}

export interface CollectorPluginMeta {
  collectorId: string;
  displayName: string;
  description: string;
  supportedFormats: string[];
  mode: 'manual' | 'structured' | 'snapshot' | 'log';
}

export interface CollectorRunRecord {
  run_id: string;
  collector_id: string;
  source: string;
  control_ids: string[];
  started_at: string;
  completed_at: string;
  status: 'succeeded' | 'failed';
  evidence_id: string | null;
  content_hash: string | null;
  integrity_verified: boolean;
  error: string | null;
}

export interface ComplianceAlert {
  alert_id: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  category:
    | 'integrity'
    | 'key'
    | 'coverage'
    | 'expiration'
    | 'request'
    | 'audit'
    | 'risk'
    | 'collector';
  title: string;
  detail: string;
  resource_id: string | null;
  acknowledged: boolean;
  acknowledged_at: string | null;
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

export interface EvidenceRecord {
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
}

export interface EvidenceLineage {
  supersedes_id: string | null;
  supersedes_title: string | null;
  superseded_by_id: string | null;
  superseded_by_title: string | null;
}

export interface HashChainEntry {
  index: string;
  prev_hash: string;
  payload_hash: string;
  timestamp: string;
  chain_hash: string;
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

export interface SingleVerificationResult {
  found: boolean;
  evidence_id?: string;
  content_integrity?: boolean;
  signature_valid?: boolean;
  chain_hash?: string | null;
  controls?: string[];
}

export interface PublicKeyRecord {
  key_id: string;
  public_key: string;
  label: string;
  status: KeyStatus;
  created_at: string;
  rotated_at: string | null;
  revoked_at: string | null;
  revocation_reason: string | null;
  source: 'env' | 'local_keystore' | 'imported_chain';
}

export interface ActivityEvent {
  event_id: string;
  index: number;
  timestamp: string;
  category: string;
  action: string;
  actor: string;
  summary: string;
  resource_id: string | null;
  prev_hash: string;
  event_hash: string;
}

export interface RiskItem {
  risk_id: string;
  title: string;
  category: string;
  description: string;
  likelihood: number;
  impact: number;
  inherent_score: number;
  severity: RiskSeverity;
  residual_likelihood: number;
  residual_impact: number;
  residual_score: number;
  owner: string;
  treatment_plan: string;
  status: RiskStatus;
  control_ids: string[];
  review_date: string;
  created_at: string;
  updated_at: string;
}

export interface AuditFinding {
  finding_id: string;
  control_id: string;
  title: string;
  description: string;
  severity: FindingSeverity;
  status: FindingStatus;
  owner: string;
  corrective_action: string;
  due_date: string;
  created_at: string;
  updated_at: string;
}

export interface AuditEngagement {
  audit_id: string;
  name: string;
  framework: 'SOC2' | 'ISO27001' | 'SOC2 + ISO27001';
  auditor_firm: string;
  period_start: string;
  period_end: string;
  scope: string;
  status: AuditStatus;
  findings: AuditFinding[];
  created_at: string;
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

export interface ArtifactAnalysisResult {
  engine: 'local-deterministic-v1';
  external_calls_made: false;
  content_hash: string;
  duplicate_of: Array<{ evidence_id: string; title: string; collected_at: string }>;
  suggested_controls: string[];
  suggested_evidence_type: string;
  findings: Array<{
    kind: string;
    severity: 'info' | 'warning';
    confidence: 'high' | 'medium';
    title: string;
    explanation: string;
    suggested_controls: string[];
    suggested_evidence_type: string | null;
    requires_human_review: true;
  }>;
}

export interface OverviewData {
  public_key: string;
  active_key_id: string | null;
  verification: VerificationResult;
  coverage: {
    total_controls: number;
    covered: number;
    aging: number;
    missing: number;
    soc2_total: number;
    soc2_covered: number;
    iso_total: number;
    iso_covered: number;
  };
  risk_summary: {
    total: number;
    high_or_critical: number;
  };
  audit_summary: {
    engagements: number;
    open_findings: number;
  };
  open_requests_count: number;
  open_requests: RelayRequest[];
  recent_evidence: EvidenceRecord[];
  gap_recommendations: GapRecommendation[];
}

export interface AuditPackage {
  chain: {
    chain: HashChainEntry[];
    objects: Record<string, EvidenceRecord>;
    public_key: string;
  };
  audit_report: {
    generated_at: string;
    brand: string;
    tagline: string;
    verification: VerificationResult;
    controls_covered: string[];
    evidence_count: number;
    merkle_root: string | null;
    public_keys?: Array<{
      key_id: string;
      public_key: string;
      label: string;
      status: string;
    }>;
  };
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
