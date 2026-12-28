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
