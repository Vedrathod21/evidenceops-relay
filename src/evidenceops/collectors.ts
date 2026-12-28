/**
 * Evidence collectors and plugin-based CollectorRegistry.
 * Preserves legacy FileCollector & MetadataCollector while enabling
 * modular collectors with unique IDs, execution logs, status tracking,
 * error handling, and post-ingestion integrity verification.
 */

import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import type { EvidenceObject, EvidenceStore } from './core.ts';
import { sha256Bytes, utcNowIso, writeFileAtomic } from './crypto.ts';

export class FileCollector {
  private store: EvidenceStore;

  constructor(store: EvidenceStore) {
    this.store = store;
  }

  collect(
    filePath: string,
    controlIds: string[],
    evidenceType: string,
    title: string,
    description = '',
    metadata: Record<string, unknown> = {},
  ): EvidenceObject {
    return this.store.ingestFile(filePath, {
      controlIds,
      evidenceType,
      title,
      description,
      source: filePath,
      collector: 'FileCollector',
      metadata,
    });
  }

  collectBuffer(
    data: Buffer,
    sourceName: string,
    controlIds: string[],
    evidenceType: string,
    title: string,
    description = '',
    metadata: Record<string, unknown> = {},
  ): EvidenceObject {
    return this.store.ingestBytes(data, {
      controlIds,
      evidenceType,
      title,
      description,
      source: sourceName,
      collector: 'FileCollector',
      metadata,
    });
  }
}

export class MetadataCollector {
  private store: EvidenceStore;

  constructor(store: EvidenceStore) {
    this.store = store;
  }

  collect(
    data: Record<string, unknown>,
    controlIds: string[],
    evidenceType: string,
    title: string,
    description = '',
    source = 'metadata',
  ): EvidenceObject {
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(data).sort()) {
      sorted[key] = data[key];
    }
    const serialized = Buffer.from(JSON.stringify(sorted, null, 2), 'utf-8');
    return this.store.ingestBytes(serialized, {
      controlIds,
      evidenceType,
      title,
      description,
      source,
      collector: 'MetadataCollector',
      metadata: { keys: Object.keys(data) },
    });
  }
}

export type CollectorInput = {
  controlIds: string[];
  evidenceType: string;
  title: string;
  description?: string;
  source?: string;
  filename?: string;
  content?: string | Buffer;
  data?: Record<string, unknown>;
  metadata?: Record<string, unknown>;
  version?: string;
};

export interface CollectorPlugin {
  collectorId: string;
  displayName: string;
  description: string;
  supportedFormats: string[];
  mode: 'manual' | 'structured' | 'snapshot' | 'log';
  collect: (store: EvidenceStore, input: CollectorInput) => EvidenceObject;
}

export type CollectorRunStatus = 'succeeded' | 'failed';

export interface CollectorRunRecord {
  run_id: string;
  collector_id: string;
  source: string;
  control_ids: string[];
  started_at: string;
  completed_at: string;
  status: CollectorRunStatus;
  evidence_id: string | null;
  content_hash: string | null;
  integrity_verified: boolean;
  error: string | null;
}

function stableSortObject(input: Record<string, unknown>): Record<string, unknown> {
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(input).sort()) {
    const value = input[key];
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      sorted[key] = stableSortObject(value as Record<string, unknown>);
    } else {
      sorted[key] = value;
    }
  }
  return sorted;
}

function createBuiltinPlugins(): CollectorPlugin[] {
  return [
    {
      collectorId: 'file_artifact',
      displayName: 'File Artifact Collector',
      description: 'Ingests raw files (PDF, text, JSON, CSV, binary exports) with SHA-256 hashing.',
      supportedFormats: ['txt', 'pdf', 'json', 'csv', 'md', 'log', 'bin'],
      mode: 'manual',
      collect(store, input) {
        const buffer = Buffer.isBuffer(input.content)
          ? input.content
          : Buffer.from(String(input.content ?? ''), 'utf-8');
        if (buffer.length === 0) {
          throw new Error('File artifact content cannot be empty');
        }
        const safeName = path.basename(input.filename ?? input.source ?? 'artifact.txt');
        return store.ingestBytes(buffer, {
          controlIds: input.controlIds,
          evidenceType: input.evidenceType,
          title: input.title,
          description: input.description,
          source: safeName,
          collector: 'collector:file_artifact',
          metadata: { ...(input.metadata ?? {}), collector_id: 'file_artifact' },
          version: input.version,
        });
      },
    },
    {
      collectorId: 'json_snapshot',
      displayName: 'Structured JSON Snapshot Collector',
      description: 'Deterministically sorts JSON object keys before signing for reproducible hashing.',
      supportedFormats: ['json'],
      mode: 'structured',
      collect(store, input) {
        let obj: Record<string, unknown>;
        if (input.data && typeof input.data === 'object' && !Array.isArray(input.data)) {
          obj = input.data;
        } else if (typeof input.content === 'string') {
          const parsed = JSON.parse(input.content) as unknown;
          if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
            throw new Error('JSON snapshot must be a valid JSON object');
          }
          obj = parsed as Record<string, unknown>;
        } else {
          throw new Error('Structured JSON object is required');
        }
        const serialized = Buffer.from(JSON.stringify(stableSortObject(obj), null, 2), 'utf-8');
        return store.ingestBytes(serialized, {
          controlIds: input.controlIds,
          evidenceType: input.evidenceType,
          title: input.title,
          description: input.description,
          source: path.basename(input.source ?? input.filename ?? 'snapshot.json'),
          collector: 'collector:json_snapshot',
          metadata: {
            ...(input.metadata ?? {}),
            collector_id: 'json_snapshot',
            keys: Object.keys(obj).sort(),
          },
          version: input.version,
        });
      },
    },
    {
      collectorId: 'csv_export',
      displayName: 'CSV Table Export Collector',
      description: 'Validates non-empty tabular CSV content and records row count metadata.',
      supportedFormats: ['csv'],
      mode: 'manual',
      collect(store, input) {
        const raw = Buffer.isBuffer(input.content)
          ? input.content.toString('utf-8')
          : String(input.content ?? '');
        const lines = raw
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter((l) => l.length > 0);
        if (lines.length < 2 || !lines[0].includes(',')) {
          throw new Error('CSV export requires a header line and at least one comma-separated data row');
        }
        const buffer = Buffer.from(raw, 'utf-8');
        return store.ingestBytes(buffer, {
          controlIds: input.controlIds,
          evidenceType: input.evidenceType,
          title: input.title,
          description: input.description,
          source: path.basename(input.filename ?? input.source ?? 'export.csv'),
          collector: 'collector:csv_export',
          metadata: {
            ...(input.metadata ?? {}),
            collector_id: 'csv_export',
            row_count: lines.length - 1,
            header_columns: lines[0].split(',').map((c) => c.trim()).slice(0, 40),
          },
          version: input.version,
        });
      },
    },
    {
      collectorId: 'config_snapshot',
      displayName: 'Configuration Baseline Collector',
      description: 'Captures configuration snapshots (YAML, INI, JSON, ENV-redacted templates).',
      supportedFormats: ['json', 'yaml', 'yml', 'toml', 'ini', 'conf'],
      mode: 'snapshot',
      collect(store, input) {
        const raw = Buffer.isBuffer(input.content)
          ? input.content.toString('utf-8')
          : input.data
            ? JSON.stringify(stableSortObject(input.data), null, 2)
            : String(input.content ?? '');
        if (!raw.trim()) {
          throw new Error('Configuration snapshot content cannot be empty');
        }
        const buffer = Buffer.from(raw, 'utf-8');
        return store.ingestBytes(buffer, {
          controlIds: input.controlIds,
          evidenceType: input.evidenceType || 'config',
          title: input.title,
          description: input.description,
          source: path.basename(input.filename ?? input.source ?? 'config-baseline.txt'),
          collector: 'collector:config_snapshot',
          metadata: {
            ...(input.metadata ?? {}),
            collector_id: 'config_snapshot',
            line_count: raw.split(/\r?\n/).length,
          },
          version: input.version,
        });
      },
    },
    {
      collectorId: 'system_log',
      displayName: 'System Log Collector',
      description: 'Captures system or audit log excerpts with line count and format metadata.',
      supportedFormats: ['log', 'txt', 'ndjson'],
      mode: 'log',
      collect(store, input) {
        const raw = Buffer.isBuffer(input.content)
          ? input.content.toString('utf-8')
          : String(input.content ?? '');
        const lines = raw.split(/\r?\n/).filter((l) => l.length > 0);
        if (lines.length === 0) {
          throw new Error('System log content cannot be empty');
        }
        const buffer = Buffer.from(raw, 'utf-8');
        return store.ingestBytes(buffer, {
          controlIds: input.controlIds,
          evidenceType: input.evidenceType || 'log',
          title: input.title,
          description: input.description,
          source: path.basename(input.filename ?? input.source ?? 'system.log'),
          collector: 'collector:system_log',
          metadata: {
            ...(input.metadata ?? {}),
            collector_id: 'system_log',
            line_count: lines.length,
          },
          version: input.version,
        });
      },
    },
  ];
}

/**
 * Plugin registry managing built-in and custom collectors with persistent execution logs.
 */
export class CollectorRegistry {
  private plugins = new Map<string, CollectorPlugin>();
  private runsFile: string;
  private runs: CollectorRunRecord[] = [];

  constructor(storeRoot: string) {
    this.runsFile = path.join(path.resolve(storeRoot), 'collector_runs.json');
    for (const plugin of createBuiltinPlugins()) {
      this.register(plugin);
    }
    this.loadRuns();
  }

  private loadRuns(): void {
    if (!fs.existsSync(this.runsFile)) return;
    try {
      const parsed = JSON.parse(fs.readFileSync(this.runsFile, 'utf-8')) as CollectorRunRecord[];
      if (Array.isArray(parsed)) {
        this.runs = parsed;
      }
    } catch {
      this.runs = [];
    }
  }

  private saveRuns(): void {
    writeFileAtomic(this.runsFile, JSON.stringify(this.runs.slice(-500), null, 2));
  }

  register(plugin: CollectorPlugin): void {
    if (!/^[a-z0-9_-]{2,48}$/.test(plugin.collectorId)) {
      throw new Error(`Invalid collectorId: ${plugin.collectorId}`);
    }
    this.plugins.set(plugin.collectorId, plugin);
  }

  listPlugins(): Array<Omit<CollectorPlugin, 'collect'>> {
    return Array.from(this.plugins.values()).map(({ collect: _fn, ...meta }) => meta);
  }

  getPlugin(collectorId: string): CollectorPlugin | undefined {
    return this.plugins.get(collectorId);
  }

  listRuns(limit = 50): CollectorRunRecord[] {
    const safeLimit = Math.max(1, Math.min(limit, 200));
    return this.runs.slice(-safeLimit).reverse();
  }

  run(
    collectorId: string,
    store: EvidenceStore,
    input: CollectorInput,
  ): { evidence: EvidenceObject; run: CollectorRunRecord } {
    const plugin = this.plugins.get(collectorId);
    if (!plugin) {
      throw new Error(`Collector plugin not found: ${collectorId}`);
    }
    const startedAt = utcNowIso();
    const source = path.basename(input.filename ?? input.source ?? collectorId);
    try {
      const evidence = plugin.collect(store, input);
      const savedBytes = store.readContent(evidence.evidence_id);
      const verified = savedBytes !== null && sha256Bytes(savedBytes) === evidence.content_hash;
      const record: CollectorRunRecord = {
        run_id: randomUUID(),
        collector_id: collectorId,
        source,
        control_ids: [...input.controlIds],
        started_at: startedAt,
        completed_at: utcNowIso(),
        status: verified ? 'succeeded' : 'failed',
        evidence_id: evidence.evidence_id,
        content_hash: evidence.content_hash,
        integrity_verified: verified,
        error: verified ? null : 'Post-ingestion SHA-256 verification failed',
      };
      this.runs.push(record);
      this.saveRuns();
      return { evidence, run: record };
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Collector execution failed';
      const record: CollectorRunRecord = {
        run_id: randomUUID(),
        collector_id: collectorId,
        source,
        control_ids: [...input.controlIds],
        started_at: startedAt,
        completed_at: utcNowIso(),
        status: 'failed',
        evidence_id: null,
        content_hash: null,
        integrity_verified: false,
        error: message,
      };
      this.runs.push(record);
      this.saveRuns();
      throw err;
    }
  }

  reset(): void {
    this.runs = [];
    this.saveRuns();
  }
}
