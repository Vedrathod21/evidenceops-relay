import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

import { FileCollector, MetadataCollector } from '../src/evidenceops/collectors.ts';
import { ControlRegistry } from '../src/evidenceops/controls.ts';
import { EvidenceChain, EvidenceObject, EvidenceStore } from '../src/evidenceops/core.ts';
import { HashChain, Signer } from '../src/evidenceops/crypto.ts';
import { verifyChain, verifyEvidence } from '../src/evidenceops/verify.ts';

function makeTmpDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'evidenceops-test-'));
}

test('hash chain append and verify', () => {
  const hc = new HashChain();
  hc.append('aaa111');
  const h2 = hc.append('bbb222');
  assert.equal(hc.verify(), true);
  assert.equal(hc.tip(), h2);
  assert.equal(hc.entries.length, 2);
  hc.entries[0].payload_hash = 'tampered';
  assert.equal(hc.verify(), false);
});

test('signer roundtrip', () => {
  const s = new Signer();
  const data = Buffer.from('evidence payload', 'utf-8');
  const sig = s.sign(data);
  assert.equal(s.verify(data, sig), true);
  assert.equal(s.verify(Buffer.from('other', 'utf-8'), sig), false);
  const pem = s.exportPrivatePem();
  const s2 = Signer.fromPrivatePem(pem);
  assert.equal(s2.verify(data, sig), true);
});

test('control registry', () => {
  const reg = new ControlRegistry();
  assert.ok(reg.get('CC6.1'));
  assert.ok(reg.get('A.8.15'));
  const soc = reg.byFramework('SOC2');
  assert.ok(soc.length >= 4);
  const mapped = reg.mapEvidenceType('access_log');
  assert.ok(mapped.some((c) => c.id === 'CC6.1'));
});

test('evidence object payload hash stable', () => {
  const obj = new EvidenceObject({
    evidence_id: 'test-id',
    control_ids: ['CC6.1', 'A.8.15'],
    evidence_type: 'log',
    title: 'Test',
    description: 'desc',
    content_hash: 'abc',
    content_size: 10,
    source: 'test',
    collector: 'test',
    collected_at: '2026-01-01T00:00:00+00:00',
    metadata: { k: 'v' },
  });
  const h1 = obj.computePayloadHash();
  const h2 = obj.computePayloadHash();
  assert.equal(h1, h2);
  const obj2 = new EvidenceObject({
    evidence_id: 'test-id',
    control_ids: ['A.8.15', 'CC6.1'],
    evidence_type: 'log',
    title: 'Test',
    description: 'desc',
    content_hash: 'abc',
    content_size: 10,
    source: 'test',
    collector: 'test',
    collected_at: '2026-01-01T00:00:00+00:00',
    metadata: { k: 'v' },
  });
  assert.equal(obj2.computePayloadHash(), h1);
});

test('evidence chain add and verify', () => {
  const chain = new EvidenceChain();
  const obj = new EvidenceObject({
    evidence_id: 'e1',
    control_ids: ['CC6.1'],
    evidence_type: 'policy',
    title: 'Access Policy',
    description: '',
    content_hash: 'deadbeef',
    content_size: 100,
    source: 'manual',
    collector: 'test',
    collected_at: '2026-01-01T00:00:00+00:00',
  });
  chain.add(obj);
  assert.ok(obj.chain_hash);
  assert.ok(obj.signature);
  assert.equal(chain.verify(), true);
  assert.equal(chain.tip(), obj.chain_hash);
});

test('store ingest verify export', () => {
  const tmp = makeTmpDir();
  try {
    const store = new EvidenceStore(path.join(tmp, 'store'));
    const sample = path.join(tmp, 'sample_policy.txt');
    fs.writeFileSync(sample, 'This is the Information Security Policy v1.0\nApproved by CISO.\n');

    const collector = new FileCollector(store);
    const obj = collector.collect(
      sample,
      ['A.5.1', 'CC6.1'],
      'policy',
      'Information Security Policy',
      'Approved policy document',
    );
    assert.ok(obj.evidence_id);
    assert.ok(obj.content_hash);
    assert.ok(obj.chain_hash);

    const meta = new MetadataCollector(store);
    meta.collect(
      { users: 42, mfa_enabled: true, last_review: '2026-12-01' },
      ['CC6.2', 'A.8.2'],
      'access_review',
      'Quarterly Access Review Snapshot',
    );
    assert.equal(store.listEvidence().length, 2);

    const result = store.verifyAll();
    assert.equal(result.overall, true);
    assert.equal(result.chain_integrity, true);
    assert.equal(result.signatures_valid, true);
    assert.equal(result.content_integrity, true);
    assert.equal(result.count, 2);

    const exportDir = path.join(tmp, 'audit_pkg');
    store.exportAuditPackage(exportDir);
    assert.ok(fs.existsSync(path.join(exportDir, 'chain.json')));
    assert.ok(fs.existsSync(path.join(exportDir, 'audit_report.json')));
    const report = JSON.parse(fs.readFileSync(path.join(exportDir, 'audit_report.json'), 'utf-8'));
    assert.equal(report.verification.overall, true);
    assert.ok(report.controls_covered.includes('A.5.1'));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('tamper detection', () => {
  const tmp = makeTmpDir();
  try {
    const storePath = path.join(tmp, 'store');
    const store = new EvidenceStore(storePath);
    const sample = path.join(tmp, 'log.txt');
    fs.writeFileSync(sample, 'login success user=admin\n');
    new FileCollector(store).collect(sample, ['A.8.15'], 'log', 'Auth Log Sample');
    assert.equal(store.verifyAll().overall, true);

    const contentDir = path.join(storePath, 'content');
    const contentFiles = fs.readdirSync(contentDir);
    assert.ok(contentFiles.length > 0);
    fs.writeFileSync(path.join(contentDir, contentFiles[0]), 'TAMPERED');
    const result = store.verifyAll();
    assert.equal(result.content_integrity, false);
    assert.equal(result.overall, false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('verify helpers and pre-seeded demo store', () => {
  const tmp = makeTmpDir();
  try {
    const storePath = path.join(tmp, 'store');
    const store = new EvidenceStore(storePath);
    const sample = path.join(tmp, 'cfg.json');
    fs.writeFileSync(sample, '{"mfa": true}');
    const obj = new FileCollector(store).collect(sample, ['CC6.1'], 'config', 'MFA Config');
    const res = verifyChain(storePath);
    assert.equal(res.overall, true);
    const res2 = verifyEvidence(storePath, obj.evidence_id);
    assert.equal(res2.found, true);
    assert.equal(res2.content_integrity, true);
    assert.equal(res2.signature_valid, true);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  const demoRes = verifyChain(path.resolve('demo/store'));
  assert.equal(demoRes.overall, true);
  assert.equal(demoRes.count, 3);
});

test('relay requests and independent package verification', async () => {
  const { RelayManager, verifySerializedPackage } = await import('../src/evidenceops/relay.ts');
  const tmp = makeTmpDir();
  try {
    const storePath = path.join(tmp, 'store');
    const store = new EvidenceStore(storePath);
    const relay = new RelayManager(storePath);

    const req = relay.createRequest({
      control_ids: ['CC6.3'],
      evidence_type: 'offboarding',
      title: 'Offboarding Export',
      instructions: 'Export CSV',
      owner: 'Marcus Chen',
      owner_email: 'marcus@example.com',
      due_date: '2026-12-31',
      cadence: 'monthly',
    });
    assert.equal(req.status, 'open');

    const obj = store.ingestBytes(Buffer.from('user,deactivated_at\nalice,2026-12-20\n'), {
      controlIds: req.control_ids,
      evidenceType: req.evidence_type,
      title: req.title,
      source: 'offboarding.csv',
      collector: 'FileCollector',
      metadata: { request_id: req.request_id },
      version: '1.0',
    });
    const fulfilled = relay.fulfillRequest(req.request_id, obj.evidence_id);
    assert.equal(fulfilled?.status, 'fulfilled');

    const pkg = store.buildAuditPackage();
    const validResult = verifySerializedPackage(pkg);
    assert.equal(validResult.valid, true);
    assert.equal(validResult.chain_integrity, true);
    assert.equal(validResult.signatures_valid, true);
    assert.equal(validResult.payload_integrity, true);

    // Tamper with a signed title in the exported package and ensure verifier catches it
    const tampered = structuredClone(pkg);
    tampered.chain.objects[obj.evidence_id].title = 'Altered Title';
    const invalidResult = verifySerializedPackage(tampered);
    assert.equal(invalidResult.valid, false);
    assert.equal(invalidResult.payload_integrity, false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('P0 chain-to-object consistency, Merkle root, key rotation, and revocation', async () => {
  const { ActivityLog } = await import('../src/evidenceops/activity.ts');
  const { computeMerkleRoot } = await import('../src/evidenceops/crypto.ts');
  const tmp = makeTmpDir();
  try {
    const storePath = path.join(tmp, 'store');
    const store = new EvidenceStore(storePath);
    const firstKeyId = store.keyManager.getActiveKeyRecord()!.key_id;

    const e1 = store.ingestBytes(Buffer.from('policy v1'), {
      controlIds: ['A.5.1'],
      evidenceType: 'policy',
      title: 'Policy v1',
      source: 'policy.txt',
    });

    // Merkle root must be deterministic 64-char SHA-256 hex
    const root1 = store.chain.merkleRoot();
    assert.ok(root1 && root1.length === 64);
    assert.equal(computeMerkleRoot([e1.chain_hash!]), root1);

    // Duplicate detection finds exact SHA-256 match
    assert.equal(store.findByContentHash(e1.content_hash).length, 1);

    // Rotate key and confirm persistence across store reload
    const rotated = store.keyManager.rotate('Q1 2027 Key');
    assert.notEqual(rotated.key_id, firstKeyId);
    store.syncSignerFromKeyManager();
    store.ingestBytes(Buffer.from('policy v2'), {
      controlIds: ['A.5.1'],
      evidenceType: 'policy',
      title: 'Policy v2',
      source: 'policy_v2.txt',
      version: '1.1',
    });

    const reloaded = new EvidenceStore(storePath);
    assert.equal(reloaded.keyManager.getActiveKeyRecord()!.key_id, rotated.key_id);
    const check = reloaded.verifyAll();
    assert.equal(check.overall, true);
    assert.equal(check.chain_object_consistency, true);
    assert.equal(check.no_revoked_keys, true);

    // Revoking old key raises a warning while preserving cryptographic validity check
    reloaded.keyManager.revoke(firstKeyId, 'Scheduled rotation compromise drill');
    const revokedCheck = reloaded.verifyAll();
    assert.equal(revokedCheck.no_revoked_keys, false);
    assert.ok(revokedCheck.warnings.length > 0);

    // Tamper chain entry payload_hash directly to prove chain-to-object check catches it
    reloaded.chain.hashChain.entries[0].payload_hash = 'f'.repeat(64);
    assert.equal(reloaded.verifyAll().overall, false);

    // Activity log hash chain verifies and detects tampering
    const log = new ActivityLog(storePath);
    log.record({ category: 'evidence', action: 'test.one', summary: 'First event' });
    log.record({ category: 'key', action: 'test.two', summary: 'Second event' });
    assert.equal(log.verify().valid, true);
    assert.equal(log.verify().count, 2);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('risk register, audit findings, and local compliance intelligence', async () => {
  const { RiskManager } = await import('../src/evidenceops/risk.ts');
  const { AuditManager } = await import('../src/evidenceops/audit.ts');
  const { analyzeDraftArtifact } = await import('../src/evidenceops/intelligence.ts');
  const tmp = makeTmpDir();
  try {
    const storePath = path.join(tmp, 'store');
    const store = new EvidenceStore(storePath);
    const rm = new RiskManager(storePath);
    const am = new AuditManager(storePath);

    const risk = rm.create({
      title: 'Test Risk',
      category: 'Access',
      description: 'Desc',
      likelihood: 4,
      impact: 5,
      owner: 'Owner',
      treatment_plan: 'Plan',
      control_ids: ['CC6.1'],
      review_date: '2027-01-01',
    });
    assert.equal(risk.inherent_score, 20);
    assert.equal(risk.severity, 'critical');

    const audit = am.createAudit({
      name: 'Test Audit',
      framework: 'SOC2',
      auditor_firm: 'Auditor',
      period_start: '2026-01-01',
      period_end: '2026-12-31',
      scope: 'Prod',
    });
    const finding = am.addFinding(audit.audit_id, {
      control_id: 'CC6.3',
      title: 'Sample Finding',
      description: 'Fix it',
      severity: 'medium',
      owner: 'Owner',
      corrective_action: 'Upload CSV',
      due_date: '2027-01-15',
    });
    assert.ok(finding);
    const updated = am.updateFindingStatus(audit.audit_id, finding!.finding_id, 'remediated');
    assert.equal(updated?.status, 'remediated');

    // Local intelligence classifies policy text and detects screenshot warnings
    const policyText = Buffer.from('Information Security Policy Approved by CISO');
    const analysis = analyzeDraftArtifact(policyText, 'is_policy.txt', store, store.registry);
    assert.equal(analysis.external_calls_made, false);
    assert.ok(analysis.suggested_controls.includes('A.5.1'));

    const shotAnalysis = analyzeDraftArtifact(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00]), 'shot.png', store, store.registry);
    assert.ok(shotAnalysis.findings.some((f) => f.kind === 'quality_check' && f.severity === 'warning'));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('v1.2 plugin collector registry, execution logs, and integrity checks', async () => {
  const { CollectorRegistry } = await import('../src/evidenceops/collectors.ts');
  const tmp = makeTmpDir();
  try {
    const storePath = path.join(tmp, 'store');
    const store = new EvidenceStore(storePath);
    const col = new CollectorRegistry(storePath);

    assert.ok(col.listPlugins().length >= 5);

    const csvOutcome = col.run('csv_export', store, {
      controlIds: ['CC6.3'],
      evidenceType: 'offboarding',
      title: 'Dec Offboarding Export',
      filename: 'offboarding.csv',
      content: 'user,status\nalice,disabled\nbob,disabled\n',
    });
    assert.equal(csvOutcome.run.status, 'succeeded');
    assert.equal(csvOutcome.run.integrity_verified, true);
    assert.equal(csvOutcome.evidence.metadata.row_count, 2);

    const jsonOutcome = col.run('json_snapshot', store, {
      controlIds: ['CC6.1'],
      evidenceType: 'config',
      title: 'IAM Snapshot',
      data: { z_flag: true, a_mfa: 'enforced' },
    });
    assert.equal(jsonOutcome.run.status, 'succeeded');
    assert.equal(store.readContent(jsonOutcome.evidence.evidence_id)?.toString('utf-8').startsWith('{\n  "a_mfa"'), true);

    assert.throws(() => {
      col.run('csv_export', store, {
        controlIds: ['CC6.3'],
        evidenceType: 'offboarding',
        title: 'Bad CSV',
        content: 'not-a-valid-csv',
      });
    });

    const runs = col.listRuns();
    assert.equal(runs.length, 3);
    assert.equal(runs[0].status, 'failed');
    assert.ok(runs[0].error);
    assert.equal(store.verifyAll().overall, true);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('v1.2 non-destructive lifecycle overlay, path traversal checks, and cross-framework maps', async () => {
  const { EvidenceLifecycleManager } = await import('../src/evidenceops/lifecycle.ts');
  const tmp = makeTmpDir();
  try {
    const storePath = path.join(tmp, 'store');
    const store = new EvidenceStore(storePath);
    const life = new EvidenceLifecycleManager(storePath);

    const ev = store.ingestBytes(Buffer.from('immutable content'), {
      controlIds: ['CC6.1', 'A.5.1'],
      evidenceType: 'policy',
      title: 'Immutable Policy',
      source: 'policy.txt',
    });
    const originalHash = ev.content_hash;
    const originalChainHash = ev.chain_hash;

    const updated = life.update(ev.evidence_id, {
      category: 'governance',
      tags: ['SOC2', 'Q4-Review', 'soc2'],
      owner: 'Elena Vance',
      expires_at: '2027-12-31',
      retention_policy: '7 years',
      status: 'approved',
      reviewer: 'CISO',
      note: 'Reviewed raw export',
    });
    assert.deepEqual(updated.tags, ['soc2', 'q4-review']);
    assert.equal(updated.status, 'approved');
    assert.equal(updated.review_history.length, 1);

    // Ensure signed evidence and chain remain untouched and fully valid
    const reloaded = new EvidenceStore(storePath);
    assert.equal(reloaded.get(ev.evidence_id)?.content_hash, originalHash);
    assert.equal(reloaded.get(ev.evidence_id)?.chain_hash, originalChainHash);
    assert.equal(reloaded.verifyAll().overall, true);

    // Path traversal attempts must be blocked
    assert.equal(reloaded.readContent('../chain.json'), null);
    assert.equal(reloaded.readContent('../../etc/passwd'), null);
    assert.throws(() => life.update('../evil', { status: 'approved' }));

    // Cross-framework mappings available and queryable
    const frameworks = store.registry.listFrameworks();
    assert.ok(frameworks.some((f) => f.id === 'NIST_CSF' && f.tier === 'cross_reference'));
    assert.ok(store.registry.byFramework('NIST_CSF').length > 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('v1.3 compliance alerts engine, acknowledgments, and safe HTML executive report', async () => {
  const { AlertEngine } = await import('../src/evidenceops/alerts.ts');
  const { AuditManager } = await import('../src/evidenceops/audit.ts');
  const { CollectorRegistry } = await import('../src/evidenceops/collectors.ts');
  const { EvidenceLifecycleManager } = await import('../src/evidenceops/lifecycle.ts');
  const { RelayManager } = await import('../src/evidenceops/relay.ts');
  const { buildExecutiveReportHtml } = await import('../src/evidenceops/report.ts');
  const { RiskManager } = await import('../src/evidenceops/risk.ts');
  const tmp = makeTmpDir();
  try {
    const storePath = path.join(tmp, 'store');
    const store = new EvidenceStore(storePath);
    const relay = new RelayManager(storePath);
    const lifecycle = new EvidenceLifecycleManager(storePath);
    const risks = new RiskManager(storePath);
    const audits = new AuditManager(storePath);
    const collectors = new CollectorRegistry(storePath);
    const alertsEngine = new AlertEngine(storePath);

    const ev = store.ingestBytes(Buffer.from('test'), {
      controlIds: ['CC6.1'],
      evidenceType: 'policy',
      title: 'Policy <script>alert(1)</script>',
      source: 'p.txt',
    });
    lifecycle.update(ev.evidence_id, { expires_at: '2020-01-01', status: 'approved' });

    const alerts = alertsEngine.evaluate({
      store,
      registry: store.registry,
      relay,
      lifecycle,
      risks,
      audits,
      collectors,
      nowMs: new Date('2026-12-28T00:00:00Z').getTime(),
    });
    assert.ok(alerts.some((a) => a.category === 'expiration' && a.resource_id === ev.evidence_id));
    assert.ok(alerts.some((a) => a.category === 'coverage'));

    const expAlert = alerts.find((a) => a.category === 'expiration')!;
    alertsEngine.acknowledge(expAlert.alert_id);
    const reloadedAlerts = new AlertEngine(storePath).evaluate({
      store,
      registry: store.registry,
      relay,
      lifecycle,
      risks,
      audits,
      collectors,
      nowMs: new Date('2026-12-28T00:00:00Z').getTime(),
    });
    assert.equal(reloadedAlerts.find((a) => a.alert_id === expAlert.alert_id)?.acknowledged, true);

    const html = buildExecutiveReportHtml({
      version: '1.3.0',
      verification: store.verifyAll(),
      matrix: relay.buildControlMatrix(store.registry, store),
      risks: risks.list(),
      audits: audits.list(),
      alerts,
    });
    assert.equal(html.includes('<script>alert(1)</script>'), false);
    assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('v1.4 streaming sha256File, public-safe backup bundle, and tamper detection', async () => {
  const { buildBackupBundle, verifyBackupBundle } = await import('../src/evidenceops/backup.ts');
  const { sha256Bytes, sha256File } = await import('../src/evidenceops/crypto.ts');
  const { EvidenceLifecycleManager } = await import('../src/evidenceops/lifecycle.ts');
  const tmp = makeTmpDir();
  try {
    // Streaming SHA-256 over a >128 KiB multi-chunk binary file
    const bigFile = path.join(tmp, 'large.bin');
    const bigBuf = Buffer.alloc(160 * 1024);
    for (let i = 0; i < bigBuf.length; i += 1) {
      bigBuf[i] = (i * 31) % 251;
    }
    fs.writeFileSync(bigFile, bigBuf);
    assert.equal(sha256File(bigFile), sha256Bytes(bigBuf));

    // Build store with text + binary evidence and lifecycle state
    const storePath = path.join(tmp, 'store');
    const store = new EvidenceStore(storePath);
    const lifecycle = new EvidenceLifecycleManager(storePath);
    const ev = store.ingestBytes(bigBuf, {
      controlIds: ['CC6.1'],
      evidenceType: 'config',
      title: 'Binary Snapshot',
      source: 'large.bin',
    });
    store.ingestBytes(Buffer.from('approved access policy text'), {
      controlIds: ['A.5.1'],
      evidenceType: 'policy',
      title: 'Access Policy',
      source: 'policy.txt',
    });
    lifecycle.update(ev.evidence_id, { owner: 'SecOps', status: 'approved', tags: ['backup-test'] });

    // Confirm private key directory exists on disk before exporting
    assert.ok(fs.existsSync(path.join(storePath, '.keys')));

    const bundle = buildBackupBundle(storePath, '1.4.0');
    const serialized = JSON.stringify(bundle);
    assert.equal(bundle.excludes_private_keys, true);
    assert.equal(serialized.includes('PRIVATE KEY'), false);
    assert.equal(bundle.files.some((f) => f.path.includes('.keys') || f.path.endsWith('.pem')), false);
    assert.ok(bundle.files.some((f) => f.path === 'chain.json'));
    assert.ok(bundle.files.some((f) => f.path === 'evidence_lifecycle.json'));
    assert.ok(bundle.files.some((f) => f.path === `content/${ev.evidence_id}`));

    const cleanCheck = verifyBackupBundle(bundle);
    assert.equal(cleanCheck.valid, true);
    assert.equal(cleanCheck.no_private_keys, true);
    assert.equal(cleanCheck.manifest_complete, true);
    assert.equal(cleanCheck.hashes_valid, true);

    // Tamper with backed-up binary content
    const tampered = structuredClone(bundle);
    const targetFile = tampered.files.find((f) => f.path === `content/${ev.evidence_id}`)!;
    targetFile.content = Buffer.from('CORRUPTED').toString('base64');
    const tamperedCheck = verifyBackupBundle(tampered);
    assert.equal(tamperedCheck.valid, false);
    assert.equal(tamperedCheck.hashes_valid, false);

    // Attempt to smuggle a private key path or traversal path
    const evilPath = structuredClone(bundle);
    evilPath.files.push({
      path: '.keys/signing.pem',
      size: 4,
      sha256: sha256Bytes('test'),
      encoding: 'utf8',
      content: '-----BEGIN PRIVATE KEY-----',
    });
    const evilCheck = verifyBackupBundle(evilPath);
    assert.equal(evilCheck.valid, false);
    assert.equal(evilCheck.no_private_keys, false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('v1.5 Merkle inclusion proofs and safe non-destructive backup restore', async () => {
  const { buildBackupBundle, restoreBackupBundle } = await import('../src/evidenceops/backup.ts');
  const {
    computeMerkleProof,
    computeMerkleRoot,
    sha256Bytes,
    verifyMerkleProof,
  } = await import('../src/evidenceops/crypto.ts');

  // Verify Merkle inclusion proofs across tree sizes 1, 2, 3, 5, and 7 (odd and even)
  for (const size of [1, 2, 3, 5, 7]) {
    const leaves = Array.from({ length: size }, (_, i) => sha256Bytes(`leaf-${size}-${i}`));
    const root = computeMerkleRoot(leaves)!;
    for (let i = 0; i < size; i += 1) {
      const proof = computeMerkleProof(leaves, i)!;
      assert.equal(proof.merkle_root, root);
      assert.equal(proof.leaf_index, i);
      assert.equal(verifyMerkleProof(proof).valid, true);
    }
    // Tampering leaf hash must invalidate the proof
    const bad = structuredClone(computeMerkleProof(leaves, 0)!);
    bad.leaf_hash = sha256Bytes('forged-leaf');
    assert.equal(verifyMerkleProof(bad).valid, false);
  }
  assert.equal(computeMerkleProof([], 0), null);

  // Full backup -> restore -> verifyChain round-trip
  const tmp = makeTmpDir();
  try {
    const srcStorePath = path.join(tmp, 'src_store');
    const restoredPath = path.join(tmp, 'restored_store');
    const srcStore = new EvidenceStore(srcStorePath);
    const e1 = srcStore.ingestBytes(Buffer.from('artifact one'), {
      controlIds: ['CC6.1'],
      evidenceType: 'policy',
      title: 'One',
      source: 'one.txt',
    });
    const e2 = srcStore.ingestBytes(Buffer.from('artifact two'), {
      controlIds: ['A.5.1'],
      evidenceType: 'config',
      title: 'Two',
      source: 'two.json',
    });
    srcStore.ingestBytes(Buffer.from('artifact three'), {
      controlIds: ['A.8.15'],
      evidenceType: 'log',
      title: 'Three',
      source: 'three.log',
    });

    const bundle = buildBackupBundle(srcStorePath, '1.5.0');
    const restoreRes = restoreBackupBundle(bundle, restoredPath);
    assert.equal(restoreRes.excludes_private_keys, true);
    assert.ok(restoreRes.files_written >= 7);
    assert.equal(fs.existsSync(path.join(restoredPath, '.keys')), false);

    // Restored store verifies independently (chain, signatures, content, Merkle root)
    const restoredVerify = verifyChain(restoredPath);
    assert.equal(restoredVerify.overall, true);
    assert.equal(restoredVerify.count, 3);
    assert.equal(restoredVerify.merkle_root, srcStore.chain.merkleRoot());

    // Restoring again into the non-empty directory must fail cleanly
    assert.throws(() => restoreBackupBundle(bundle, restoredPath));

    // Confirm single-leaf Merkle proof on real store evidence matches restored root
    const leaves = srcStore.chain.hashChain.entries.map((e) => e.chain_hash);
    const p1 = computeMerkleProof(leaves, leaves.indexOf(e1.chain_hash!))!;
    const p2 = computeMerkleProof(leaves, leaves.indexOf(e2.chain_hash!))!;
    assert.equal(verifyMerkleProof(p1).valid, true);
    assert.equal(verifyMerkleProof(p2).valid, true);
    assert.equal(p1.merkle_root, restoredVerify.merkle_root);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
