/**
 * EvidenceOps Relay CLI (Node.js 22 native TypeScript port of cli.py).
 *
 * Usage:
 *   node src/cli.ts --store ./demo/store verify
 *   node src/cli.ts --store ./demo/store list
 *   node src/cli.ts --store ./demo/store controls
 *   node src/cli.ts --store ./demo/store alerts
 *   node src/cli.ts --store ./demo/store export --out ./demo/audit_package
 *   node src/cli.ts --store ./demo/store backup --out ./evidenceops_backup.json
 *   node src/cli.ts --store ./demo/store proof <evidence_id>
 *   node src/cli.ts verify-package ./path/to/package.json
 *   node src/cli.ts verify-backup ./path/to/evidenceops_backup.json
 *   node src/cli.ts verify-proof ./path/to/proof.json
 *   node src/cli.ts restore-backup ./path/to/evidenceops_backup.json --out ./restored_store
 */

import fs from 'node:fs';
import path from 'node:path';

import { AlertEngine } from './evidenceops/alerts.ts';
import { AuditManager } from './evidenceops/audit.ts';
import {
  buildBackupBundle,
  restoreBackupBundle,
  verifyBackupBundle,
} from './evidenceops/backup.ts';
import { CollectorRegistry } from './evidenceops/collectors.ts';
import { ControlRegistry } from './evidenceops/controls.ts';
import { EvidenceStore } from './evidenceops/core.ts';
import { computeMerkleProof, verifyMerkleProof } from './evidenceops/crypto.ts';
import { VERSION } from './evidenceops/index.ts';
import { EvidenceLifecycleManager } from './evidenceops/lifecycle.ts';
import { RelayManager, verifySerializedPackage } from './evidenceops/relay.ts';
import { RiskManager } from './evidenceops/risk.ts';

function parseArgs(argv: string[]): { storeDir: string; outDir: string; cmd: string; rest: string[] } {
  let storeDir = process.env.EVIDENCE_STORE_DIR ?? './demo/store';
  let outDir = './audit_package';
  const positional: string[] = [];

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--store' && argv[i + 1]) {
      storeDir = argv[i + 1];
      i += 1;
    } else if (token === '--out' && argv[i + 1]) {
      outDir = argv[i + 1];
      i += 1;
    } else {
      positional.push(token);
    }
  }

  return {
    storeDir: path.resolve(storeDir),
    outDir: path.resolve(outDir),
    cmd: positional[0] ?? 'help',
    rest: positional.slice(1),
  };
}

function main(): void {
  const { storeDir, outDir, cmd, rest } = parseArgs(process.argv.slice(2));

  if (cmd === 'help' || cmd === '--help' || cmd === '-h') {
    console.log(`EvidenceOps Relay CLI v${VERSION}`);
    console.log('Commands:');
    console.log('  --store <dir> verify                  Verify chain, payload consistency, signatures, content, Merkle root');
    console.log('  --store <dir> list                    List signed evidence objects');
    console.log('  --store <dir> controls                List controls and cross-framework references');
    console.log('  --store <dir> alerts                  Evaluate deterministic compliance alerts');
    console.log('  --store <dir> export --out <dir>      Export self-contained auditor package');
    console.log('  --store <dir> backup --out <file>     Export public-safe full store backup JSON (no private keys)');
    console.log('  --store <dir> proof <evidence_id>     Generate O(log n) Merkle inclusion proof for one evidence object');
    console.log('  verify-package <file.json>            Independently verify a serialized audit package JSON');
    console.log('  verify-backup <file.json>             Independently verify a backup bundle manifest and SHA-256 digests');
    console.log('  verify-proof <file.json>              Independently verify a Merkle inclusion proof JSON');
    console.log('  restore-backup <file.json> --out <d>  Safely restore a verified backup into a new/empty directory');
    return;
  }

  if (cmd === 'verify-package') {
    const target = rest[0];
    if (!target) {
      console.error('Error: provide path to audit package JSON.');
      process.exit(1);
    }
    const raw = JSON.parse(fs.readFileSync(path.resolve(target), 'utf-8')) as unknown;
    const result = verifySerializedPackage(raw);
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.valid ? 0 : 1);
  }

  if (cmd === 'verify-backup') {
    const target = rest[0];
    if (!target) {
      console.error('Error: provide path to backup bundle JSON.');
      process.exit(1);
    }
    const raw = JSON.parse(fs.readFileSync(path.resolve(target), 'utf-8')) as unknown;
    const result = verifyBackupBundle(raw);
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.valid ? 0 : 1);
  }

  if (cmd === 'verify-proof') {
    const target = rest[0];
    if (!target) {
      console.error('Error: provide path to Merkle proof JSON.');
      process.exit(1);
    }
    const raw = JSON.parse(fs.readFileSync(path.resolve(target), 'utf-8')) as Record<string, unknown>;
    const proof = raw.proof ?? raw;
    const result = verifyMerkleProof(proof);
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.valid ? 0 : 1);
  }

  if (cmd === 'restore-backup') {
    const target = rest[0];
    if (!target) {
      console.error('Error: provide path to backup bundle JSON.');
      process.exit(1);
    }
    try {
      const raw = JSON.parse(fs.readFileSync(path.resolve(target), 'utf-8')) as unknown;
      const result = restoreBackupBundle(raw, outDir);
      console.log(JSON.stringify(result, null, 2));
    } catch (err) {
      console.error(`Restore failed: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
    return;
  }

  const store = new EvidenceStore(storeDir);

  if (cmd === 'verify') {
    const result = store.verifyAll();
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.overall ? 0 : 1);
  }

  if (cmd === 'list') {
    const list = store.listEvidence().map((o) => ({
      evidence_id: o.evidence_id,
      title: o.title,
      version: o.version,
      control_ids: o.control_ids,
      content_hash: o.content_hash,
      collected_at: o.collected_at,
    }));
    console.log(JSON.stringify({ count: list.length, evidence: list }, null, 2));
    return;
  }

  if (cmd === 'controls') {
    const registry = new ControlRegistry();
    console.log(
      JSON.stringify(
        { catalog_version: registry.catalogVersion, controls: registry.listAll() },
        null,
        2,
      ),
    );
    return;
  }

  if (cmd === 'alerts') {
    const registry = new ControlRegistry();
    const relay = new RelayManager(storeDir);
    const lifecycle = new EvidenceLifecycleManager(storeDir);
    const risks = new RiskManager(storeDir);
    const audits = new AuditManager(storeDir);
    const collectors = new CollectorRegistry(storeDir);
    const alerts = new AlertEngine(storeDir).evaluate({
      store,
      registry,
      relay,
      lifecycle,
      risks,
      audits,
      collectors,
    });
    console.log(JSON.stringify({ count: alerts.length, alerts }, null, 2));
    return;
  }

  if (cmd === 'export') {
    const written = store.exportAuditPackage(outDir);
    console.log(JSON.stringify({ exported_to: written }, null, 2));
    return;
  }

  if (cmd === 'backup') {
    const targetFile = path.extname(outDir) === '.json' ? outDir : path.join(outDir, 'evidenceops_backup.json');
    fs.mkdirSync(path.dirname(targetFile), { recursive: true });
    const bundle = buildBackupBundle(storeDir, VERSION);
    fs.writeFileSync(targetFile, JSON.stringify(bundle, null, 2), 'utf-8');
    console.log(
      JSON.stringify(
        {
          exported_to: targetFile,
          format: bundle.format,
          files_count: bundle.files.length,
          excludes_private_keys: bundle.excludes_private_keys,
        },
        null,
        2,
      ),
    );
    return;
  }

  if (cmd === 'proof') {
    const evidenceId = rest[0];
    if (!evidenceId) {
      console.error('Error: provide evidence ID.');
      process.exit(1);
    }
    const obj = store.get(evidenceId);
    if (!obj || !obj.chain_hash) {
      console.error('Error: evidence object not found in chain.');
      process.exit(1);
    }
    const leaves = store.chain.hashChain.entries.map((e) => e.chain_hash);
    const leafIndex = leaves.indexOf(obj.chain_hash);
    const proof = computeMerkleProof(leaves, leafIndex);
    if (!proof) {
      console.error('Error: could not compute Merkle inclusion proof.');
      process.exit(1);
    }
    console.log(
      JSON.stringify(
        {
          evidence_id: obj.evidence_id,
          chain_hash: obj.chain_hash,
          proof,
          verification: verifyMerkleProof(proof),
        },
        null,
        2,
      ),
    );
    return;
  }

  console.error(`Unknown command: ${cmd}. Run with --help for usage.`);
  process.exit(1);
}

main();
