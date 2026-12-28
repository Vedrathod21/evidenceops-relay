import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';

import { createApiApp, resolveWritableStoreDir } from '../src/serverApp.ts';

function copySeedWithoutKeys(seedDir: string, targetDir: string): void {
  fs.cpSync(seedDir, targetDir, {
    recursive: true,
    filter: (src) => {
      const rel = path.relative(seedDir, src);
      if (!rel) return true;
      const segments = rel.split(path.sep);
      if (segments.includes('.keys')) return false;
      if (src.toLowerCase().endsWith('.pem')) return false;
      return true;
    },
  });
}

async function startTestServer(storeDir: string): Promise<{
  server: Server;
  baseUrl: string;
}> {
  const app = createApiApp({ storeDir });
  const server = await new Promise<Server>((resolve) => {
    const srv = app.listen(0, '127.0.0.1', () => resolve(srv));
  });
  const addr = server.address() as AddressInfo;
  return { server, baseUrl: `http://127.0.0.1:${addr.port}` };
}

test('resolveWritableStoreDir copies seed without private keys when VERCEL=1', () => {
  const prevVercel = process.env.VERCEL;
  const prevStore = process.env.EVIDENCE_STORE_DIR;
  const tmpStore = path.resolve('/tmp', 'evidenceops-store');
  const backupExisted = fs.existsSync(tmpStore);
  let backupDir: string | null = null;

  try {
    if (backupExisted) {
      backupDir = fs.mkdtempSync(path.join(os.tmpdir(), 'eo-tmp-backup-'));
      fs.cpSync(tmpStore, backupDir, { recursive: true });
      fs.rmSync(tmpStore, { recursive: true, force: true });
    }

    delete process.env.EVIDENCE_STORE_DIR;
    process.env.VERCEL = '1';

    const resolved = resolveWritableStoreDir();
    assert.equal(resolved, tmpStore);
    assert.equal(fs.existsSync(path.join(resolved, 'chain.json')), true);
    assert.equal(fs.existsSync(path.join(resolved, '.keys')), false);

    // Ensure no .pem files exist anywhere under copied /tmp store
    const checkNoPem = (dir: string): void => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          checkNoPem(full);
        } else {
          assert.equal(entry.name.toLowerCase().endsWith('.pem'), false, `Unexpected PEM file: ${full}`);
        }
      }
    };
    checkNoPem(resolved);
  } finally {
    if (prevVercel === undefined) delete process.env.VERCEL;
    else process.env.VERCEL = prevVercel;
    if (prevStore === undefined) delete process.env.EVIDENCE_STORE_DIR;
    else process.env.EVIDENCE_STORE_DIR = prevStore;

    fs.rmSync(tmpStore, { recursive: true, force: true });
    if (backupDir) {
      fs.cpSync(backupDir, tmpStore, { recursive: true });
      fs.rmSync(backupDir, { recursive: true, force: true });
    }
  }
});

test('End-to-end HTTP suite verifies all critical API, crypto, backup, and security flows', async () => {
  const seedDir = path.resolve(process.cwd(), 'demo', 'store');
  const tempStoreDir = fs.mkdtempSync(path.join(os.tmpdir(), 'evidenceops-e2e-'));
  copySeedWithoutKeys(seedDir, tempStoreDir);

  const { server, baseUrl } = await startTestServer(tempStoreDir);

  try {
    // 1. Health & security headers
    const healthRes = await fetch(`${baseUrl}/api/v1/health`);
    assert.equal(healthRes.status, 200);
    assert.equal(healthRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(healthRes.headers.get('referrer-policy'), 'strict-origin-when-cross-origin');
    assert.ok(healthRes.headers.get('x-request-id'));
    const health = (await healthRes.json()) as Record<string, unknown>;
    assert.equal(health.status, 'ok');
    assert.equal(health.version, '1.6.0');
    assert.equal(health.external_ai_enabled, false);
    assert.ok(Number(health.evidence_count) >= 3);

    // 2. Executive overview & baseline cryptographic verification
    const overviewRes = await fetch(`${baseUrl}/api/v1/overview`);
    assert.equal(overviewRes.status, 200);
    const overview = (await overviewRes.json()) as {
      verification: { overall: boolean };
      coverage: { total_controls: number };
    };
    assert.equal(overview.verification.overall, true);
    assert.ok(overview.coverage.total_controls >= 10);

    // 3. Controls, frameworks, matrix, and governance update
    const fwRes = await fetch(`${baseUrl}/api/v1/controls/frameworks`);
    assert.equal(fwRes.status, 200);
    const fwData = (await fwRes.json()) as { frameworks: unknown[] };
    assert.ok(fwData.frameworks.length >= 2);

    const matrixRes = await fetch(`${baseUrl}/api/v1/matrix?framework=SOC2`);
    assert.equal(matrixRes.status, 200);

    const govRes = await fetch(`${baseUrl}/api/v1/controls/CC6.1/governance`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ owner: 'E2E Security Lead', cadence: 'monthly' }),
    });
    assert.equal(govRes.status, 200);
    const gov = (await govRes.json()) as { owner: string; cadence: string };
    assert.equal(gov.owner, 'E2E Security Lead');
    assert.equal(gov.cadence, 'monthly');

    // 4. Create request -> Ingest evidence fulfilling request -> Search & lifecycle update
    const reqCreateRes = await fetch(`${baseUrl}/api/v1/requests`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        control_ids: ['CC6.1'],
        title: 'E2E MFA Config Snapshot',
        owner: 'Platform Ops',
        due_date: '2027-01-15',
        evidence_type: 'config',
        cadence: 'monthly',
      }),
    });
    assert.equal(reqCreateRes.status, 201);
    const createdReq = (await reqCreateRes.json()) as { request_id: string };
    assert.ok(createdReq.request_id);

    const ingestRes = await fetch(`${baseUrl}/api/v1/ingest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mode: 'file',
        control_ids: ['CC6.1'],
        evidence_type: 'config',
        title: 'E2E MFA Policy Evidence',
        filename: 'mfa-policy.json',
        content: JSON.stringify({ mfa_required: true, enforcement: 'strict' }),
        request_id: createdReq.request_id,
      }),
    });
    assert.equal(ingestRes.status, 201);
    const ingested = (await ingestRes.json()) as { evidence_id: string; chain_hash: string };
    assert.ok(ingested.evidence_id);

    const searchRes = await fetch(`${baseUrl}/api/v1/evidence?q=e2e%20mfa%20policy`);
    assert.equal(searchRes.status, 200);
    const searchData = (await searchRes.json()) as { evidence: Array<{ evidence_id: string }> };
    assert.ok(searchData.evidence.some((e) => e.evidence_id === ingested.evidence_id));

    const detailRes = await fetch(`${baseUrl}/api/v1/evidence/${ingested.evidence_id}`);
    assert.equal(detailRes.status, 200);
    const detail = (await detailRes.json()) as { content_available: boolean; content_preview: string };
    assert.equal(detail.content_available, true);
    assert.ok(detail.content_preview.includes('mfa_required'));

    const lifeRes = await fetch(`${baseUrl}/api/v1/evidence/${ingested.evidence_id}/lifecycle`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        status: 'approved',
        reviewer: 'E2E Auditor',
        tags: ['e2e', 'mfa'],
      }),
    });
    assert.equal(lifeRes.status, 200);
    const life = (await lifeRes.json()) as { status: string; tags: string[] };
    assert.equal(life.status, 'approved');
    assert.ok(life.tags.includes('mfa'));

    // 5. Collector plugin execution & run history
    const colRunRes = await fetch(`${baseUrl}/api/v1/collectors/csv_export/run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        control_ids: ['CC6.2'],
        title: 'E2E Access Review CSV',
        evidence_type: 'access_log',
        content: 'user,role,mfa\nalice,admin,true\nbob,viewer,true\n',
        filename: 'access_review.csv',
      }),
    });
    assert.equal(colRunRes.status, 201);

    const colRunsRes = await fetch(`${baseUrl}/api/v1/collectors/runs`);
    assert.equal(colRunsRes.status, 200);
    const colRuns = (await colRunsRes.json()) as { runs: unknown[] };
    assert.ok(colRuns.runs.length >= 1);

    // 6. Local deterministic compliance intelligence
    const intelRes = await fetch(`${baseUrl}/api/v1/intelligence/analyze`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        filename: 'backup_retention.log',
        content: 'Automated IAM access audit logging enabled; encryption at rest AES-256.',
      }),
    });
    assert.equal(intelRes.status, 200);

    const gapsRes = await fetch(`${baseUrl}/api/v1/intelligence/gaps`);
    assert.equal(gapsRes.status, 200);
    const gaps = (await gapsRes.json()) as { external_calls_made: boolean };
    assert.equal(gaps.external_calls_made, false);

    // 7. Risk Register CRUD
    const riskCreateRes = await fetch(`${baseUrl}/api/v1/risks`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        title: 'E2E Residual Storage Risk',
        owner: 'Infra Lead',
        likelihood: 3,
        impact: 4,
        control_ids: ['A.8.9'],
      }),
    });
    assert.equal(riskCreateRes.status, 201);
    const createdRisk = (await riskCreateRes.json()) as { risk_id: string };

    const riskPatchRes = await fetch(`${baseUrl}/api/v1/risks/${createdRisk.risk_id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'mitigating' }),
    });
    assert.equal(riskPatchRes.status, 200);
    const patchedRisk = (await riskPatchRes.json()) as { status: string };
    assert.equal(patchedRisk.status, 'mitigating');

    const riskDelRes = await fetch(`${baseUrl}/api/v1/risks/${createdRisk.risk_id}`, {
      method: 'DELETE',
    });
    assert.equal(riskDelRes.status, 200);

    // 8. Audit Engagements & Findings lifecycle
    const auditCreateRes = await fetch(`${baseUrl}/api/v1/audits`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'E2E SOC 2 Readiness', framework: 'SOC2' }),
    });
    assert.equal(auditCreateRes.status, 201);
    const audit = (await auditCreateRes.json()) as { audit_id: string };

    const auditStatusRes = await fetch(`${baseUrl}/api/v1/audits/${audit.audit_id}/status`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status: 'fieldwork' }),
    });
    assert.equal(auditStatusRes.status, 200);

    const findingRes = await fetch(`${baseUrl}/api/v1/audits/${audit.audit_id}/findings`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        control_id: 'CC8.1',
        title: 'E2E Change Ticket Check',
        severity: 'low',
      }),
    });
    assert.equal(findingRes.status, 201);
    const finding = (await findingRes.json()) as { finding_id: string };

    const findingPatchRes = await fetch(
      `${baseUrl}/api/v1/audits/${audit.audit_id}/findings/${finding.finding_id}`,
      {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: 'remediated' }),
      },
    );
    assert.equal(findingPatchRes.status, 200);

    // 9. Alerts & acknowledgment
    const alertsRes = await fetch(`${baseUrl}/api/v1/alerts`);
    assert.equal(alertsRes.status, 200);
    const alertsData = (await alertsRes.json()) as { alerts: Array<{ alert_id: string }> };
    if (alertsData.alerts.length > 0) {
      const ackRes = await fetch(`${baseUrl}/api/v1/alerts/${encodeURIComponent(alertsData.alerts[0].alert_id)}/ack`, {
        method: 'POST',
      });
      assert.equal(ackRes.status, 200);
    }

    // 10. Executive HTML report
    const reportRes = await fetch(`${baseUrl}/api/v1/reports/executive`);
    assert.equal(reportRes.status, 200);
    assert.ok((reportRes.headers.get('content-type') ?? '').includes('text/html'));
    const reportHtml = await reportRes.text();
    assert.ok(reportHtml.includes('CLOUD DYNASTY'));

    // 11. Keys endpoint (public only), rotation, and revocation
    const keysRes = await fetch(`${baseUrl}/api/v1/keys`);
    assert.equal(keysRes.status, 200);
    const keysRaw = await keysRes.text();
    assert.equal(keysRaw.includes('PRIVATE KEY'), false);

    const rotateRes = await fetch(`${baseUrl}/api/v1/keys/rotate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ label: 'E2E Rotated Key' }),
    });
    assert.equal(rotateRes.status, 201);
    const rotated = (await rotateRes.json()) as { key_id: string };

    const revokeRes = await fetch(`${baseUrl}/api/v1/keys/${rotated.key_id}/revoke`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reason: 'E2E test cleanup' }),
    });
    assert.equal(revokeRes.status, 200);

    // 12. Full store verification
    const verifyRes = await fetch(`${baseUrl}/api/v1/verify`);
    assert.equal(verifyRes.status, 200);
    const verify = (await verifyRes.json()) as {
      overall: boolean;
      chain_object_consistency: boolean;
      content_integrity: boolean;
      signatures_valid: boolean;
    };
    assert.equal(verify.overall, true);
    assert.equal(verify.chain_object_consistency, true);
    assert.equal(verify.content_integrity, true);
    assert.equal(verify.signatures_valid, true);

    // 13. Single-artifact verification & Merkle inclusion proof round-trip + tamper rejection
    const singleVerifyRes = await fetch(`${baseUrl}/api/v1/verify/${ingested.evidence_id}`);
    assert.equal(singleVerifyRes.status, 200);
    const singleVerify = (await singleVerifyRes.json()) as {
      found: boolean;
      content_integrity: boolean;
      signature_valid: boolean;
    };
    assert.equal(singleVerify.found, true);
    assert.equal(singleVerify.content_integrity, true);
    assert.equal(singleVerify.signature_valid, true);

    const proofRes = await fetch(`${baseUrl}/api/v1/verify/${ingested.evidence_id}/proof`);
    assert.equal(proofRes.status, 200);
    const proofPayload = (await proofRes.json()) as {
      proof: { leaf_hash: string; [key: string]: unknown };
      verification: { valid: boolean };
    };
    assert.equal(proofPayload.verification.valid, true);

    const proofVerifyOk = await fetch(`${baseUrl}/api/v1/verify/proof`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ proof: proofPayload.proof }),
    });
    assert.equal(((await proofVerifyOk.json()) as { valid: boolean }).valid, true);

    const tamperedProof = { ...proofPayload.proof, leaf_hash: '0'.repeat(64) };
    const proofVerifyBad = await fetch(`${baseUrl}/api/v1/verify/proof`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ proof: tamperedProof }),
    });
    assert.equal(((await proofVerifyBad.json()) as { valid: boolean }).valid, false);

    // 14. Exported audit package verification + tamper rejection
    const exportRes = await fetch(`${baseUrl}/api/v1/export`);
    assert.equal(exportRes.status, 200);
    const exportPkg = (await exportRes.json()) as {
      chain: { objects: Record<string, { title: string }> };
    };

    const pkgOk = await fetch(`${baseUrl}/api/v1/verify/package`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ package: exportPkg }),
    });
    assert.equal(((await pkgOk.json()) as { valid: boolean }).valid, true);

    const tamperedPkg = structuredClone(exportPkg);
    const firstKey = Object.keys(tamperedPkg.chain.objects)[0];
    tamperedPkg.chain.objects[firstKey].title = 'TAMPERED TITLE';
    const pkgBad = await fetch(`${baseUrl}/api/v1/verify/package`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ package: tamperedPkg }),
    });
    assert.equal(((await pkgBad.json()) as { valid: boolean }).valid, false);

    // 15. Public-safe full store backup (no private keys) + tamper rejection
    const backupRes = await fetch(`${baseUrl}/api/v1/backup`);
    assert.equal(backupRes.status, 200);
    const backupRaw = await backupRes.text();
    assert.equal(backupRaw.includes('PRIVATE KEY'), false);
    const backup = JSON.parse(backupRaw) as {
      excludes_private_keys: boolean;
      files: Array<{ content: string; [key: string]: unknown }>;
    };
    assert.equal(backup.excludes_private_keys, true);

    const backupOk = await fetch(`${baseUrl}/api/v1/backup/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ backup }),
    });
    assert.equal(((await backupOk.json()) as { valid: boolean }).valid, true);

    const tamperedBackup = structuredClone(backup);
    tamperedBackup.files[0].content = `${tamperedBackup.files[0].content}TAMPERED`;
    const backupBad = await fetch(`${baseUrl}/api/v1/backup/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ backup: tamperedBackup }),
    });
    assert.equal(((await backupBad.json()) as { valid: boolean }).valid, false);

    // 16. Tamper-evident activity log integrity
    const activityRes = await fetch(`${baseUrl}/api/v1/activity`);
    assert.equal(activityRes.status, 200);
    const activity = (await activityRes.json()) as { integrity: { valid: boolean } };
    assert.equal(activity.integrity.valid, true);

    // 17. Security checks: path traversal / invalid IDs -> 400; unknown API route -> 404 JSON
    const badId1 = await fetch(`${baseUrl}/api/v1/evidence/..%2Fchain`);
    assert.equal(badId1.status, 400);

    const badId2 = await fetch(`${baseUrl}/api/v1/verify/bad!id/proof`);
    assert.equal(badId2.status, 400);

    const notFoundRes = await fetch(`${baseUrl}/api/v1/does-not-exist`);
    assert.equal(notFoundRes.status, 404);
    assert.ok((notFoundRes.headers.get('content-type') ?? '').includes('application/json'));
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
    fs.rmSync(tempStoreDir, { recursive: true, force: true });
  }
});

test('Bundled Vercel api/index.mjs boots from empty cwd and serves all 12 workspace startup endpoints', async () => {
  const bundlePath = path.resolve(process.cwd(), 'api', 'index.mjs');
  assert.equal(fs.existsSync(bundlePath), true, 'Expected compiled api/index.mjs bundle to exist');

  const prevCwd = process.cwd();
  const prevVercel = process.env.VERCEL;
  const prevStore = process.env.EVIDENCE_STORE_DIR;
  const emptyCwd = fs.mkdtempSync(path.join(os.tmpdir(), 'eo-empty-cwd-'));
  const tmpStore = path.resolve('/tmp', 'evidenceops-store');
  const hadTmpStore = fs.existsSync(tmpStore);
  let tmpBackup: string | null = null;
  let server: Server | null = null;

  try {
    if (hadTmpStore) {
      tmpBackup = fs.mkdtempSync(path.join(os.tmpdir(), 'eo-tmp-backup2-'));
      fs.cpSync(tmpStore, tmpBackup, { recursive: true });
      fs.rmSync(tmpStore, { recursive: true, force: true });
    }

    delete process.env.EVIDENCE_STORE_DIR;
    process.env.VERCEL = '1';
    process.chdir(emptyCwd);

    const mod = (await import(`${pathToFileURL(bundlePath).href}?t=${Date.now()}`)) as {
      default: (req: unknown, res: unknown) => void;
    };
    server = await new Promise<Server>((resolve) => {
      const srv = createServer((req, res) => mod.default(req, res));
      srv.listen(0, '127.0.0.1', () => resolve(srv));
    });
    const addr = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    const startupPaths = [
      '/api/overview',
      '/api/matrix',
      '/api/requests',
      '/api/evidence',
      '/api/chain',
      '/api/risks',
      '/api/audits',
      '/api/keys',
      '/api/activity',
      '/api/v1/collectors',
      '/api/v1/collectors/runs',
      '/api/v1/alerts',
    ];
    const responses = await Promise.all(startupPaths.map((p) => fetch(`${baseUrl}${p}`)));
    for (let i = 0; i < responses.length; i += 1) {
      assert.equal(responses[i].status, 200, `Expected 200 from ${startupPaths[i]}`);
    }

    const overview = (await responses[0].json()) as { verification: { overall: boolean } };
    assert.equal(overview.verification.overall, true);

    // Verify rewrite normalization when Vercel passes original URL header
    const rewriteRes = await fetch(`${baseUrl}/api/index`, {
      headers: { 'x-vercel-original-url': '/api/v1/health' },
    });
    assert.equal(rewriteRes.status, 200);
    const rewriteHealth = (await rewriteRes.json()) as { status: string; runtime: string };
    assert.equal(rewriteHealth.status, 'ok');
    assert.equal(rewriteHealth.runtime, 'vercel-serverless');
  } finally {
    process.chdir(prevCwd);
    if (prevVercel === undefined) delete process.env.VERCEL;
    else process.env.VERCEL = prevVercel;
    if (prevStore === undefined) delete process.env.EVIDENCE_STORE_DIR;
    else process.env.EVIDENCE_STORE_DIR = prevStore;

    if (server) {
      await new Promise<void>((resolve, reject) => {
        server!.close((err) => (err ? reject(err) : resolve()));
      });
    }
    fs.rmSync(emptyCwd, { recursive: true, force: true });
    fs.rmSync(tmpStore, { recursive: true, force: true });
    if (tmpBackup) {
      fs.cpSync(tmpBackup, tmpStore, { recursive: true });
      fs.rmSync(tmpBackup, { recursive: true, force: true });
    }
  }
});

