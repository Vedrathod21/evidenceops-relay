export interface ControlItem {
  id: string;
  framework: 'SOC2' | 'ISO27001' | 'BOTH';
  title: string;
  description: string;
  evidence_types: string[];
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

export interface HashChainEntry {
  index: string;
  prev_hash: string;
  payload_hash: string;
  timestamp: string;
  chain_hash: string;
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

export interface SingleVerificationResult {
  found: boolean;
  evidence_id?: string;
  content_integrity?: boolean;
  signature_valid?: boolean;
  chain_hash?: string | null;
  controls?: string[];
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
  };
}
