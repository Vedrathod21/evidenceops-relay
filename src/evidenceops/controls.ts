/**
 * Control registry mapping evidence to SOC 2 / ISO 27001 control IDs.
 */

export interface Control {
  id: string;
  framework: 'SOC2' | 'ISO27001' | 'BOTH';
  title: string;
  description: string;
  evidence_types: string[];
}

export class ControlRegistry {
  private controls: Map<string, Control>;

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
      },
      {
        id: 'CC6.2',
        framework: 'SOC2',
        title: 'Access Control Changes',
        description:
          'Prior to issuing system credentials and granting system access, the entity registers and authorizes new internal and external users.',
        evidence_types: ['access_request', 'approval', 'identity'],
      },
      {
        id: 'CC6.3',
        framework: 'SOC2',
        title: 'Access Removal',
        description: 'The entity removes access to protected information assets when appropriate.',
        evidence_types: ['access_removal', 'offboarding'],
      },
      {
        id: 'CC7.1',
        framework: 'SOC2',
        title: 'System Monitoring',
        description:
          'To meet its objectives, the entity uses detection and monitoring procedures to identify changes to configurations.',
        evidence_types: ['monitoring_log', 'alert', 'config_change'],
      },
      {
        id: 'CC7.2',
        framework: 'SOC2',
        title: 'Anomaly Detection',
        description:
          'The entity monitors system components and the operation of those components for anomalies.',
        evidence_types: ['siem', 'anomaly', 'log'],
      },
      {
        id: 'A.5.1',
        framework: 'ISO27001',
        title: 'Policies for information security',
        description:
          'A set of policies for information security shall be defined, approved by management, published and communicated.',
        evidence_types: ['policy', 'approval', 'distribution'],
      },
      {
        id: 'A.8.2',
        framework: 'ISO27001',
        title: 'Privileged access rights',
        description:
          'The allocation and use of privileged access rights shall be restricted and controlled.',
        evidence_types: ['privileged_access', 'access_log', 'review'],
      },
      {
        id: 'A.8.9',
        framework: 'ISO27001',
        title: 'Configuration management',
        description:
          'Configurations, including security configurations, of hardware, software, services and networks shall be established, documented, implemented, monitored and reviewed.',
        evidence_types: ['config', 'baseline', 'change'],
      },
      {
        id: 'A.8.15',
        framework: 'ISO27001',
        title: 'Logging',
        description:
          'Logs that record activities, exceptions, faults and other relevant events shall be produced, stored, protected and analysed.',
        evidence_types: ['log', 'log_retention', 'integrity'],
      },
      {
        id: 'A.8.16',
        framework: 'ISO27001',
        title: 'Monitoring activities',
        description:
          'Networks, systems and applications shall be monitored for anomalous behaviour and appropriate actions taken.',
        evidence_types: ['monitoring', 'alert', 'response'],
      },
      {
        id: 'A.5.10',
        framework: 'ISO27001',
        title: 'Acceptable use of information and other associated assets',
        description:
          'Rules for the acceptable use and procedures for handling information and other associated assets shall be identified, documented and implemented.',
        evidence_types: ['policy', 'acknowledgment'],
      },
      {
        id: 'CC8.1',
        framework: 'SOC2',
        title: 'Change Management',
        description:
          'The entity authorizes, designs, develops or acquires, configures, documents, tests, approves, and implements changes.',
        evidence_types: ['change_request', 'approval', 'test_result', 'deployment'],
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
    return this.listAll().filter((c) => c.framework === framework || c.framework === 'BOTH');
  }

  mapEvidenceType(evidenceType: string): Control[] {
    return this.listAll().filter((c) => c.evidence_types.includes(evidenceType));
  }
}
