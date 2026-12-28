/**
 * Evidence collectors.
 */

import type { EvidenceObject, EvidenceStore } from './core.ts';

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
