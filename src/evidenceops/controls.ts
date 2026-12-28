/**
 * Control registry mapping evidence to SOC 2 / ISO 27001 control IDs,
 * plus informational cross-framework reference mappings (NIST CSF, CIS, GDPR, HIPAA, PCI DSS).
 * Note: Cross-framework references indicate thematic alignment for planning only
 * and do not constitute official compliance certification or complete framework requirements.
 */

export type PrimaryFramework = 'SOC2' | 'ISO27001' | 'BOTH';

export interface CrossFrameworkRef {
  framework: 'NIST_CSF' | 'CIS' | 'GDPR' | 'HIPAA' | 'PCI_DSS';
  reference: string;
  note: string;
}

export interface Control {
  id: string;
  framework: PrimaryFramework;
  title: string;
  description: string;
  evidence_types: string[];
  cross_mappings?: CrossFrameworkRef[];
}

export interface FrameworkSummary {
  id: string;
  label: string;
  tier: 'primary' | 'cross_reference';
  control_count: number;
  note: string;
}

export class ControlRegistry {
  private controls: Map<string, Control>;
  readonly catalogVersion = '2026.1';

  constructor() {
    this.controls = new Map();
    this.seed();
  }

  private seed(): void {
    const seeds: Control[] = [
      {
        id: 'CC6.1',
        framework: 'SOC2',
        title: 'Logical Access Security',
        description:
          'The entity implements logical access security software, infrastructure, and architectures over protected information assets.',
        evidence_types: ['access_log', 'config', 'policy'],
        cross_mappings: [
          { framework: 'NIST_CSF', reference: 'PR.AA-01', note: 'Identity and access management' },
          { framework: 'CIS', reference: 'CIS-5', note: 'Account management' },
          { framework: 'PCI_DSS', reference: 'Req 7', note: 'Restrict access by business need' },
          { framework: 'HIPAA', reference: '164.312(a)', note: 'Technical access control' },
        ],
      },
      {
        id: 'CC6.2',
        framework: 'SOC2',
        title: 'Access Control Changes',
        description:
          'Prior to issuing system credentials and granting system access, the entity registers and authorizes new internal and external users.',
        evidence_types: ['access_request', 'approval', 'identity'],
        cross_mappings: [
          { framework: 'NIST_CSF', reference: 'PR.AA-02', note: 'Identity provisioning verification' },
          { framework: 'CIS', reference: 'CIS-6', note: 'Access control management' },
        ],
      },
      {
        id: 'CC6.3',
        framework: 'SOC2',
        title: 'Access Removal',
        description: 'The entity removes access to protected information assets when appropriate.',
        evidence_types: ['access_removal', 'offboarding'],
        cross_mappings: [
          { framework: 'NIST_CSF', reference: 'PR.AA-05', note: 'Access permission revocation' },
          { framework: 'CIS', reference: 'CIS-5.3', note: 'Disable dormant/departed accounts' },
          { framework: 'GDPR', reference: 'Art. 32', note: 'Confidentiality of personal data' },
        ],
      },
      {
        id: 'CC7.1',
        framework: 'SOC2',
        title: 'System Monitoring',
        description:
          'To meet its objectives, the entity uses detection and monitoring procedures to identify changes to configurations.',
        evidence_types: ['monitoring_log', 'alert', 'config_change'],
        cross_mappings: [
          { framework: 'NIST_CSF', reference: 'DE.CM-01', note: 'Continuous monitoring' },
          { framework: 'CIS', reference: 'CIS-8', note: 'Audit log management' },
        ],
      },
      {
        id: 'CC7.2',
        framework: 'SOC2',
        title: 'Anomaly Detection',
        description:
          'The entity monitors system components and the operation of those components for anomalies.',
        evidence_types: ['siem', 'anomaly', 'log'],
        cross_mappings: [
          { framework: 'NIST_CSF', reference: 'DE.AE-02', note: 'Event analysis' },
          { framework: 'PCI_DSS', reference: 'Req 10', note: 'Log and monitor all access' },
        ],
      },
      {
        id: 'CC8.1',
        framework: 'SOC2',
        title: 'Change Management',
        description:
          'The entity authorizes, designs, develops or acquires, configures, documents, tests, approves, and implements changes.',
        evidence_types: ['change_request', 'approval', 'test_result', 'deployment'],
        cross_mappings: [
          { framework: 'NIST_CSF', reference: 'PR.PS-02', note: 'Software and change maintenance' },
          { framework: 'PCI_DSS', reference: 'Req 6', note: 'Develop and maintain secure systems' },
        ],
      },
      {
        id: 'A.5.1',
        framework: 'ISO27001',
        title: 'Policies for information security',
        description:
          'A set of policies for information security shall be defined, approved by management, published and communicated.',
        evidence_types: ['policy', 'approval', 'distribution'],
        cross_mappings: [
          { framework: 'NIST_CSF', reference: 'GV.PO-01', note: 'Cybersecurity policy established' },
          { framework: 'GDPR', reference: 'Art. 24', note: 'Data protection governance policy' },
          { framework: 'HIPAA', reference: '164.316(a)', note: 'Policies and procedures' },
        ],
      },
      {
        id: 'A.5.10',
        framework: 'ISO27001',
        title: 'Acceptable use of information and other associated assets',
        description:
          'Rules for the acceptable use and procedures for handling information and other associated assets shall be identified, documented and implemented.',
        evidence_types: ['policy', 'acknowledgment'],
        cross_mappings: [
          { framework: 'NIST_CSF', reference: 'GV.RM-01', note: 'Governance expectations' },
          { framework: 'GDPR', reference: 'Art. 5', note: 'Lawful data handling principles' },
        ],
      },
      {
        id: 'A.8.2',
        framework: 'ISO27001',
        title: 'Privileged access rights',
        description:
          'The allocation and use of privileged access rights shall be restricted and controlled.',
        evidence_types: ['privileged_access', 'access_log', 'review'],
        cross_mappings: [
          { framework: 'CIS', reference: 'CIS-5.4', note: 'Restrict administrator privileges' },
          { framework: 'PCI_DSS', reference: 'Req 7.2', note: 'Least-privilege access model' },
        ],
      },
      {
        id: 'A.8.9',
        framework: 'ISO27001',
        title: 'Configuration management',
        description:
          'Configurations, including security configurations, of hardware, software, services and networks shall be established, documented, implemented, monitored and reviewed.',
        evidence_types: ['config', 'baseline', 'change'],
        cross_mappings: [
          { framework: 'NIST_CSF', reference: 'PR.PS-01', note: 'Configuration management practices' },
          { framework: 'CIS', reference: 'CIS-4', note: 'Secure configuration' },
        ],
      },
      {
        id: 'A.8.15',
        framework: 'ISO27001',
        title: 'Logging',
        description:
          'Logs that record activities, exceptions, faults and other relevant events shall be produced, stored, protected and analysed.',
        evidence_types: ['log', 'log_retention', 'integrity'],
        cross_mappings: [
          { framework: 'CIS', reference: 'CIS-8', note: 'Audit log management' },
          { framework: 'HIPAA', reference: '164.312(b)', note: 'Audit controls' },
          { framework: 'PCI_DSS', reference: 'Req 10.2', note: 'Audit trail records' },
        ],
      },
      {
        id: 'A.8.16',
        framework: 'ISO27001',
        title: 'Monitoring activities',
        description:
          'Networks, systems and applications shall be monitored for anomalous behaviour and appropriate actions taken.',
        evidence_types: ['monitoring', 'alert', 'response'],
        cross_mappings: [
          { framework: 'NIST_CSF', reference: 'DE.CM-09', note: 'Computing monitoring' },
          { framework: 'GDPR', reference: 'Art. 33', note: 'Breach detection readiness' },
        ],
      },
    ];
    for (const control of seeds) {
      this.controls.set(control.id, control);
    }
  }

  get(controlId: string): Control | undefined {
    return this.controls.get(controlId);
  }

  listAll(): Control[] {
    return Array.from(this.controls.values());
  }

  byFramework(framework: string): Control[] {
    const normalized = framework.toUpperCase();
    if (normalized === 'SOC2' || normalized === 'ISO27001') {
      return this.listAll().filter((c) => c.framework === normalized || c.framework === 'BOTH');
    }
    return this.listAll().filter((c) =>
      (c.cross_mappings ?? []).some((m) => m.framework === normalized),
    );
  }

  mapEvidenceType(evidenceType: string): Control[] {
    return this.listAll().filter((c) => c.evidence_types.includes(evidenceType));
  }

  listFrameworks(): FrameworkSummary[] {
    const all = this.listAll();
    const countCross = (fw: CrossFrameworkRef['framework']): number =>
      all.filter((c) => (c.cross_mappings ?? []).some((m) => m.framework === fw)).length;

    return [
      {
        id: 'SOC2',
        label: 'SOC 2 (Trust Services Criteria)',
        tier: 'primary',
        control_count: all.filter((c) => c.framework === 'SOC2' || c.framework === 'BOTH').length,
        note: 'Primary seeded control set. Evidence coverage does not replace formal auditor opinion.',
      },
      {
        id: 'ISO27001',
        label: 'ISO/IEC 27001 (Annex A)',
        tier: 'primary',
        control_count: all.filter((c) => c.framework === 'ISO27001' || c.framework === 'BOTH').length,
        note: 'Primary seeded control set. Evidence coverage does not replace certification audit.',
      },
      {
        id: 'NIST_CSF',
        label: 'NIST Cybersecurity Framework',
        tier: 'cross_reference',
        control_count: countCross('NIST_CSF'),
        note: 'Informational cross-reference mapping only.',
      },
      {
        id: 'CIS',
        label: 'CIS Controls',
        tier: 'cross_reference',
        control_count: countCross('CIS'),
        note: 'Informational cross-reference mapping only.',
      },
      {
        id: 'GDPR',
        label: 'GDPR',
        tier: 'cross_reference',
        control_count: countCross('GDPR'),
        note: 'Informational cross-reference mapping only.',
      },
      {
        id: 'HIPAA',
        label: 'HIPAA Security Rule',
        tier: 'cross_reference',
        control_count: countCross('HIPAA'),
        note: 'Informational cross-reference mapping only.',
      },
      {
        id: 'PCI_DSS',
        label: 'PCI DSS',
        tier: 'cross_reference',
        control_count: countCross('PCI_DSS'),
        note: 'Informational cross-reference mapping only.',
      },
    ];
  }
}
