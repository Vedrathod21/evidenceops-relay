import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express, { type Express, type NextFunction, type Request, type Response } from 'express';

import { ActivityLog } from './evidenceops/activity.ts';
import { AlertEngine } from './evidenceops/alerts.ts';
import {
  AuditManager,
  type AuditStatus,
  type FindingSeverity,
  type FindingStatus,
} from './evidenceops/audit.ts';
import { buildBackupBundle, verifyBackupBundle } from './evidenceops/backup.ts';
import { CollectorRegistry } from './evidenceops/collectors.ts';
import { ControlRegistry } from './evidenceops/controls.ts';
import { EvidenceStore } from './evidenceops/core.ts';
import { computeMerkleProof, verifyMerkleProof } from './evidenceops/crypto.ts';
import { VERSION } from './evidenceops/index.ts';
import {
  analyzeDraftArtifact,
  buildGapRecommendations,
} from './evidenceops/intelligence.ts';
import {
  EvidenceLifecycleManager,
  type LifecycleStatus,
} from './evidenceops/lifecycle.ts';
import {
  RelayManager,
  verifySerializedPackage,
  type ReviewCadence,
} from './evidenceops/relay.ts';
import { buildExecutiveReportHtml } from './evidenceops/report.ts';
import { RiskManager, type RiskStatus } from './evidenceops/risk.ts';
import { verifyEvidence } from './evidenceops/verify.ts';

const SAFE_ID_PATTERN = /^[a-zA-Z0-9_-]+$/;
const MUTATION_WINDOW_MS = 60_000;
const MUTATION_LIMIT = 120;

export interface CreateApiAppOptions {
  storeDir?: string;
  embeddedSeed?: Record<string, string>;
}

function isServerlessRuntime(): boolean {
  return (
    process.env.VERCEL === '1' ||
    process.env.VERCEL === 'true' ||
    Boolean(process.env.VERCEL_ENV) ||
    Boolean(process.env.AWS_LAMBDA_FUNCTION_NAME)
  );
}

function isDirWritable(dir: string): boolean {
  try {
    fs.accessSync(dir, fs.constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

function isSafeSeedRelPath(relPath: string): boolean {
  if (!relPath || relPath.startsWith('/') || relPath.includes('\\') || relPath.includes('..') || relPath.includes('\0')) {
    return false;
  }
  const segments = relPath.split('/');
  if (segments.includes('.keys')) return false;
  if (relPath.toLowerCase().endsWith('.pem')) return false;
  return true;
}

function materializeEmbeddedSeed(tmpDir: string, embeddedSeed: Record<string, string>): void {
  const resolvedRoot = path.resolve(tmpDir);
  for (const [relPath, b64] of Object.entries(embeddedSeed)) {
    if (!isSafeSeedRelPath(relPath)) continue;
    const dest = path.resolve(resolvedRoot, relPath);
    if (!dest.startsWith(resolvedRoot + path.sep)) continue;
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, Buffer.from(b64, 'base64'));
  }
}

/**
 * Resolves a writable evidence store directory.
 * On Vercel / read-only serverless runtimes, copies demo/store (or embeddedSeed
 * fallback if the file tracer omits demo/store) into /tmp/evidenceops-store
 * WITHOUT private keys (.keys / *.pem).
 */
export function resolveWritableStoreDir(
  explicitDir?: string,
  embeddedSeed?: Record<string, string>,
): string {
  if (explicitDir && explicitDir.trim()) {
    return path.resolve(explicitDir);
  }
  const envDir = process.env.EVIDENCE_STORE_DIR?.trim();
  if (envDir) {
    return path.resolve(envDir);
  }

  const seedDir = path.resolve(process.cwd(), 'demo', 'store');
  const needsTmpStore =
    isServerlessRuntime() || (fs.existsSync(seedDir) && !isDirWritable(seedDir));

  if (needsTmpStore) {
    const tmpDir = path.resolve('/tmp', 'evidenceops-store');
    const tmpChain = path.join(tmpDir, 'chain.json');
    if (!fs.existsSync(tmpChain)) {
      fs.mkdirSync(tmpDir, { recursive: true });
      if (fs.existsSync(seedDir)) {
        fs.cpSync(seedDir, tmpDir, {
          recursive: true,
          force: false,
          filter: (src) => {
            const rel = path.relative(seedDir, src);
            if (!rel) return true;
            const segments = rel.split(path.sep);
            if (segments.includes('.keys')) return false;
            if (src.toLowerCase().endsWith('.pem')) return false;
            return true;
          },
        });
      } else if (embeddedSeed && Object.keys(embeddedSeed).length > 0) {
        materializeEmbeddedSeed(tmpDir, embeddedSeed);
      }
    }
    return tmpDir;
  }

  return seedDir;
}

function parseControls(input: unknown): string[] {
  if (Array.isArray(input)) {
    return input
      .map((item) => String(item).trim())
      .filter((item) => item.length > 0 && item.length <= 32);
  }
  if (typeof input === 'string') {
    return input
      .split(',')
      .map((item) => item.trim())
      .filter((item) => item.length > 0 && item.length <= 32);
  }
  return [];
}

function getParam(val: string | string[] | undefined): string {
  if (Array.isArray(val)) return val[0] ?? '';
  return val ?? '';
}

function isLikelyText(buf: Buffer): boolean {
  const sampleLen = Math.min(buf.length, 4096);
  for (let i = 0; i < sampleLen; i += 1) {
    if (buf[i] === 0) return false;
  }
  return true;
}

function nextVersionString(currentVersion: string): string {
  const parts = currentVersion.split('.');
  const major = Number.parseInt(parts[0] ?? '1', 10);
  const minor = Number.parseInt(parts[1] ?? '0', 10);
  if (Number.isFinite(major) && Number.isFinite(minor)) {
    return `${major}.${minor + 1}`;
  }
  return '1.1';
}

export function createApiApp(options: CreateApiAppOptions = {}): Express {
  const storeDir = resolveWritableStoreDir(options.storeDir, options.embeddedSeed);

  const store = new EvidenceStore(storeDir);
  const registry = new ControlRegistry();
  const collectors = new CollectorRegistry(storeDir);
  const lifecycle = new EvidenceLifecycleManager(storeDir);
  const alertsEngine = new AlertEngine(storeDir);
  const relay = new RelayManager(storeDir);
  const risks = new RiskManager(storeDir);
  const audits = new AuditManager(storeDir);
  const activity = new ActivityLog(storeDir);

  // Serialize all mutating store operations to avoid concurrent file write races
  let mutationQueue: Promise<unknown> = Promise.resolve();
  function withStoreLock<T>(fn: () => T | Promise<T>): Promise<T> {
    const next = mutationQueue.then(fn, fn);
    mutationQueue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '10mb' }));

  // Security response headers, request IDs, and /api/v1/* versioned aliasing
  // (avoid X-Frame-Options because AI Studio runs inside an iframe)
  const rateBuckets = new Map<string, { count: number; resetAt: number }>();

  function checkMutationRateLimit(req: Request, res: Response, next: NextFunction): void {
    if (req.method === 'GET' || req.method === 'HEAD') {
      next();
      return;
    }
    const key = req.ip || 'local';
    const now = Date.now();
    const bucket = rateBuckets.get(key);
    if (!bucket || now > bucket.resetAt) {
      rateBuckets.set(key, { count: 1, resetAt: now + MUTATION_WINDOW_MS });
      res.setHeader('X-RateLimit-Limit', String(MUTATION_LIMIT));
      res.setHeader('X-RateLimit-Remaining', String(MUTATION_LIMIT - 1));
      next();
      return;
    }
    bucket.count += 1;
    res.setHeader('X-RateLimit-Limit', String(MUTATION_LIMIT));
    res.setHeader('X-RateLimit-Remaining', String(Math.max(0, MUTATION_LIMIT - bucket.count)));
    if (bucket.count > MUTATION_LIMIT) {
      res.status(429).json({ error: 'Too many write requests. Retry shortly.' });
      return;
    }
    next();
  }

  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('X-Request-Id', randomUUID());
    if (req.url.startsWith('/api/v1/')) {
      req.url = `/api/${req.url.slice('/api/v1/'.length)}`;
    }
    next();
  });
  app.use('/api', checkMutationRateLimit);

  // Lightweight service health endpoint
  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({
      status: 'ok',
      version: VERSION,
      api_versions: ['v1'],
      evidence_count: store.chain.objects.size,
      collectors_registered: collectors.listPlugins().length,
      catalog_version: registry.catalogVersion,
      external_ai_enabled: false,
      runtime: process.env.VERCEL ? 'vercel-serverless' : 'node',
    });
  });

  // Executive readiness overview
  app.get('/api/overview', (_req: Request, res: Response) => {
    const verification = store.verifyAll();
    const matrix = relay.buildControlMatrix(registry, store);
    const coveredCount = matrix.filter((row) => row.freshness === 'current').length;
    const agingCount = matrix.filter((row) => row.freshness === 'aging').length;
    const missingCount = matrix.filter((row) => row.freshness === 'missing').length;
    const openRequests = relay.listRequests('open');
    const riskList = risks.list();
    const auditList = audits.list();
    const openFindings = auditList.reduce(
      (sum, a) => sum + a.findings.filter((f) => f.status === 'open' || f.status === 'in_progress').length,
      0,
    );
    const recentEvidence = store
      .listEvidence()
      .slice(-6)
      .reverse()
      .map((obj) => obj.toDict());

    res.json({
      public_key: store.signer.publicKeyHex(),
      active_key_id: store.keyManager.getActiveKeyRecord()?.key_id ?? null,
      verification,
      coverage: {
        total_controls: matrix.length,
        covered: coveredCount,
        aging: agingCount,
        missing: missingCount,
        soc2_total: matrix.filter((r) => r.framework === 'SOC2').length,
        soc2_covered: matrix.filter((r) => r.framework === 'SOC2' && r.freshness === 'current').length,
        iso_total: matrix.filter((r) => r.framework === 'ISO27001').length,
        iso_covered: matrix.filter((r) => r.framework === 'ISO27001' && r.freshness === 'current').length,
      },
      risk_summary: {
        total: riskList.length,
        high_or_critical: riskList.filter((r) => r.severity === 'high' || r.severity === 'critical').length,
      },
      audit_summary: {
        engagements: auditList.length,
        open_findings: openFindings,
      },
      open_requests_count: openRequests.length,
      open_requests: openRequests.slice(0, 5),
      recent_evidence: recentEvidence,
      gap_recommendations: buildGapRecommendations(matrix).slice(0, 4),
      active_alerts_count: alertsEngine
        .evaluate({ store, registry, relay, lifecycle, risks, audits, collectors })
        .filter((a) => !a.acknowledged).length,
    });
  });

  // Compliance Alerts (deterministic, zero uncontrolled background jobs)
  app.get('/api/alerts', (_req: Request, res: Response) => {
    const alerts = alertsEngine.evaluate({
      store,
      registry,
      relay,
      lifecycle,
      risks,
      audits,
      collectors,
    });
    res.json({
      alerts,
      active_count: alerts.filter((a) => !a.acknowledged).length,
      total_count: alerts.length,
    });
  });

  app.post('/api/alerts/:id/ack', async (req: Request, res: Response) => {
    const alertId = getParam(req.params.id);
    try {
      const ack = await withStoreLock(() => {
        const record = alertsEngine.acknowledge(alertId);
        activity.record({
          category: 'alert',
          action: 'alert.acknowledged',
          summary: `Acknowledged compliance alert ${alertId}`,
          resource_id: alertId,
        });
        return record;
      });
      res.json(ack);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid alert ID' });
    }
  });

  // Printable HTML Executive Compliance Report (Save as PDF via browser print)
  app.get('/api/reports/executive', (_req: Request, res: Response) => {
    const verification = store.verifyAll();
    const matrix = relay.buildControlMatrix(registry, store);
    const alerts = alertsEngine.evaluate({
      store,
      registry,
      relay,
      lifecycle,
      risks,
      audits,
      collectors,
    });
    const html = buildExecutiveReportHtml({
      version: VERSION,
      verification,
      matrix,
      risks: risks.list(),
      audits: audits.list(),
      alerts,
    });
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(html);
  });

  // Controls & Matrix
  app.get('/api/controls/frameworks', (_req: Request, res: Response) => {
    res.json({
      catalog_version: registry.catalogVersion,
      frameworks: registry.listFrameworks(),
    });
  });

  app.get('/api/controls', (req: Request, res: Response) => {
    const framework = typeof req.query.framework === 'string' ? req.query.framework.trim() : '';
    const controls = framework ? registry.byFramework(framework) : registry.listAll();
    res.json({ catalog_version: registry.catalogVersion, controls });
  });

  app.get('/api/matrix', (req: Request, res: Response) => {
    const framework = typeof req.query.framework === 'string' ? req.query.framework.trim() : '';
    let matrix = relay.buildControlMatrix(registry, store);
    if (framework === 'SOC2' || framework === 'ISO27001') {
      matrix = matrix.filter((row) => row.framework === framework || row.framework === 'BOTH');
    }
    res.json({ matrix });
  });

  app.patch('/api/controls/:id/governance', async (req: Request, res: Response) => {
    const controlId = getParam(req.params.id);
    if (!registry.get(controlId)) {
      res.status(404).json({ error: 'Control not found' });
      return;
    }
    const body = (req.body ?? {}) as Record<string, unknown>;
    const cadence =
      typeof body.cadence === 'string' &&
      ['continuous', 'monthly', 'quarterly', 'annual'].includes(body.cadence)
        ? (body.cadence as ReviewCadence)
        : undefined;

    const updated = await withStoreLock(() => {
      const row = relay.updateGovernance(controlId, {
        owner: typeof body.owner === 'string' ? body.owner : undefined,
        owner_email: typeof body.owner_email === 'string' ? body.owner_email : undefined,
        cadence,
      });
      activity.record({
        category: 'control',
        action: 'governance.updated',
        summary: `Updated owner for ${controlId} to ${row.owner} (${row.cadence})`,
        resource_id: controlId,
      });
      return row;
    });
    res.json(updated);
  });

  // Relay Requests
  app.get('/api/requests', (req: Request, res: Response) => {
    const status = typeof req.query.status === 'string' ? req.query.status.trim() : undefined;
    res.json({ requests: relay.listRequests(status) });
  });

  app.post('/api/requests', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const controlIds = parseControls(body.control_ids ?? body.controls);
    const title = typeof body.title === 'string' ? body.title.trim() : '';
    const owner = typeof body.owner === 'string' ? body.owner.trim() : '';
    const ownerEmail = typeof body.owner_email === 'string' ? body.owner_email.trim() : '';
    const evidenceType = typeof body.evidence_type === 'string' ? body.evidence_type.trim() : 'config';
    const instructions = typeof body.instructions === 'string' ? body.instructions.trim() : '';
    const dueDate = typeof body.due_date === 'string' ? body.due_date.trim() : '';
    const cadenceRaw = typeof body.cadence === 'string' ? body.cadence.trim() : 'quarterly';
    const cadence: ReviewCadence = ['continuous', 'monthly', 'quarterly', 'annual'].includes(cadenceRaw)
      ? (cadenceRaw as ReviewCadence)
      : 'quarterly';

    if (controlIds.length === 0) {
      res.status(400).json({ error: 'Select at least one control ID' });
      return;
    }
    if (!title || !owner || !dueDate) {
      res.status(400).json({ error: 'Title, control owner, and due date are required' });
      return;
    }

    const created = await withStoreLock(() => {
      const reqItem = relay.createRequest({
        control_ids: controlIds,
        evidence_type: evidenceType || 'config',
        title,
        instructions,
        owner,
        owner_email: ownerEmail,
        due_date: dueDate,
        cadence,
      });
      activity.record({
        category: 'request',
        action: 'request.created',
        summary: `Requested "${title}" from ${owner} (${controlIds.join(', ')})`,
        resource_id: reqItem.request_id,
      });
      return reqItem;
    });
    res.status(201).json(created);
  });

  app.delete('/api/requests/:id', async (req: Request, res: Response) => {
    const requestId = getParam(req.params.id);
    const deleted = await withStoreLock(() => {
      const ok = relay.deleteRequest(requestId);
      if (ok) {
        activity.record({
          category: 'request',
          action: 'request.deleted',
          summary: `Removed collection request ${requestId}`,
          resource_id: requestId,
        });
      }
      return ok;
    });
    if (!deleted) {
      res.status(404).json({ error: 'Request not found' });
      return;
    }
    res.json({ deleted: true });
  });

  // Chain & Evidence
  app.get('/api/chain', (_req: Request, res: Response) => {
    const verification = store.verifyAll();
    res.json({
      public_key: store.signer.publicKeyHex(),
      active_key_id: store.keyManager.getActiveKeyRecord()?.key_id ?? null,
      tip: store.chain.tip(),
      merkle_root: store.chain.merkleRoot(),
      chain: store.chain.hashChain.toDict(),
      verification,
    });
  });

  app.get('/api/evidence', (req: Request, res: Response) => {
    const controlId = typeof req.query.control === 'string' ? req.query.control.trim() : '';
    const query = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
    const typeFilter = typeof req.query.type === 'string' ? req.query.type.trim().toLowerCase() : '';
    const collectorFilter =
      typeof req.query.collector === 'string' ? req.query.collector.trim().toLowerCase() : '';
    const tagFilter = typeof req.query.tag === 'string' ? req.query.tag.trim().toLowerCase() : '';
    const statusFilter =
      typeof req.query.status === 'string' ? req.query.status.trim().toLowerCase() : '';

    const allLife = lifecycle.listAll();
    let list = store.listEvidence(controlId || null);

    if (query) {
      list = list.filter(
        (obj) =>
          obj.title.toLowerCase().includes(query) ||
          obj.description.toLowerCase().includes(query) ||
          obj.source.toLowerCase().includes(query) ||
          obj.evidence_id.toLowerCase().includes(query) ||
          obj.control_ids.some((c) => c.toLowerCase().includes(query)),
      );
    }
    if (typeFilter) {
      list = list.filter((obj) => obj.evidence_type.toLowerCase() === typeFilter);
    }
    if (collectorFilter) {
      list = list.filter((obj) => obj.collector.toLowerCase().includes(collectorFilter));
    }
    if (tagFilter) {
      list = list.filter((obj) => (allLife[obj.evidence_id]?.tags ?? []).includes(tagFilter));
    }
    if (statusFilter) {
      list = list.filter(
        (obj) => (allLife[obj.evidence_id]?.status ?? 'pending_review') === statusFilter,
      );
    }

    const items = list.map((obj) => obj.toDict());
    res.json({
      evidence: items,
      count: items.length,
      tip: store.chain.tip(),
      merkle_root: store.chain.merkleRoot(),
    });
  });

  app.get('/api/evidence/:id', (req: Request, res: Response) => {
    const evidenceId = getParam(req.params.id);
    if (!SAFE_ID_PATTERN.test(evidenceId)) {
      res.status(400).json({ error: 'Invalid evidence ID format' });
      return;
    }
    const obj = store.get(evidenceId);
    if (!obj) {
      res.status(404).json({ error: 'Evidence object not found' });
      return;
    }
    const content = store.readContent(evidenceId);
    const preview =
      content !== null && isLikelyText(content) ? content.toString('utf-8').slice(0, 16000) : null;

    const all = store.listEvidence();
    const supersedesId =
      typeof obj.metadata.supersedes_id === 'string' ? obj.metadata.supersedes_id : null;
    const supersededBy = all.find((candidate) => candidate.metadata.supersedes_id === evidenceId);
    const duplicates = store
      .findByContentHash(obj.content_hash)
      .filter((d) => d.evidence_id !== evidenceId)
      .map((d) => ({ evidence_id: d.evidence_id, title: d.title, version: d.version }));

    res.json({
      evidence: obj.toDict(),
      lifecycle: lifecycle.get(evidenceId),
      content_preview: preview,
      content_available: content !== null,
      duplicates,
      lineage: {
        supersedes_id: supersedesId,
        supersedes_title: supersedesId ? (store.get(supersedesId)?.title ?? null) : null,
        superseded_by_id: supersededBy?.evidence_id ?? null,
        superseded_by_title: supersededBy?.title ?? null,
      },
    });
  });

  // Non-destructive evidence lifecycle overlay (never mutates signed evidence bytes or hashes)
  app.get('/api/evidence/:id/lifecycle', (req: Request, res: Response) => {
    const evidenceId = getParam(req.params.id);
    if (!SAFE_ID_PATTERN.test(evidenceId)) {
      res.status(400).json({ error: 'Invalid evidence ID format' });
      return;
    }
    if (!store.get(evidenceId)) {
      res.status(404).json({ error: 'Evidence object not found' });
      return;
    }
    res.json(lifecycle.get(evidenceId));
  });

  app.patch('/api/evidence/:id/lifecycle', async (req: Request, res: Response) => {
    const evidenceId = getParam(req.params.id);
    if (!SAFE_ID_PATTERN.test(evidenceId)) {
      res.status(400).json({ error: 'Invalid evidence ID format' });
      return;
    }
    if (!store.get(evidenceId)) {
      res.status(404).json({ error: 'Evidence object not found' });
      return;
    }
    const body = (req.body ?? {}) as Record<string, unknown>;
    try {
      const updated = await withStoreLock(() => {
        const rec = lifecycle.update(evidenceId, {
          category: typeof body.category === 'string' ? body.category : undefined,
          tags: Array.isArray(body.tags) ? body.tags.map(String) : undefined,
          owner: typeof body.owner === 'string' ? body.owner : undefined,
          expires_at:
            body.expires_at === null || typeof body.expires_at === 'string'
              ? (body.expires_at as string | null)
              : undefined,
          retention_policy:
            typeof body.retention_policy === 'string' ? body.retention_policy : undefined,
          status: typeof body.status === 'string' ? (body.status as LifecycleStatus) : undefined,
          archived: typeof body.archived === 'boolean' ? body.archived : undefined,
          reviewer: typeof body.reviewer === 'string' ? body.reviewer : undefined,
          note: typeof body.note === 'string' ? body.note : undefined,
        });
        activity.record({
          category: 'evidence',
          action: 'lifecycle.updated',
          summary: `Updated lifecycle metadata for ${evidenceId} (status: ${rec.status})`,
          resource_id: evidenceId,
        });
        return rec;
      });
      res.json(updated);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid lifecycle update' });
    }
  });

  // Plugin Collector Framework
  app.get('/api/collectors', (_req: Request, res: Response) => {
    res.json({ collectors: collectors.listPlugins() });
  });

  app.get('/api/collectors/runs', (req: Request, res: Response) => {
    const limit = Number(req.query.limit ?? 50);
    res.json({ runs: collectors.listRuns(Number.isFinite(limit) ? limit : 50) });
  });

  app.post('/api/collectors/:id/run', async (req: Request, res: Response) => {
    const collectorId = getParam(req.params.id);
    if (!collectors.getPlugin(collectorId)) {
      res.status(404).json({ error: 'Collector plugin not found' });
      return;
    }
    const body = (req.body ?? {}) as Record<string, unknown>;
    const controlIds = parseControls(body.control_ids ?? body.controls);
    const title = typeof body.title === 'string' ? body.title.trim() : '';
    const evidenceType =
      typeof body.evidence_type === 'string' ? body.evidence_type.trim() : 'config';
    if (controlIds.length === 0 || !title) {
      res.status(400).json({ error: 'Control IDs and title are required' });
      return;
    }
    try {
      const result = await withStoreLock(() => {
        const outcome = collectors.run(collectorId, store, {
          controlIds,
          evidenceType,
          title,
          description: typeof body.description === 'string' ? body.description.trim() : '',
          source: typeof body.source === 'string' ? body.source.trim() : undefined,
          filename: typeof body.filename === 'string' ? body.filename.trim() : undefined,
          content:
            typeof body.contentBase64 === 'string' && body.contentBase64.length > 0
              ? Buffer.from(body.contentBase64, 'base64')
              : typeof body.content === 'string'
                ? body.content
                : undefined,
          data:
            body.data && typeof body.data === 'object' && !Array.isArray(body.data)
              ? (body.data as Record<string, unknown>)
              : undefined,
          version: typeof body.version === 'string' ? body.version.trim() : undefined,
        });
        activity.record({
          category: 'evidence',
          action: 'collector.executed',
          summary: `Collector ${collectorId} signed "${outcome.evidence.title}"`,
          resource_id: outcome.evidence.evidence_id,
        });
        return {
          evidence: outcome.evidence.toDict(),
          run: outcome.run,
        };
      });
      res.status(201).json(result);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Collector run failed' });
    }
  });

  // Local Compliance Intelligence (no external API calls)
  app.post('/api/intelligence/analyze', (req: Request, res: Response) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const filename = typeof body.filename === 'string' ? path.basename(body.filename) : 'artifact.txt';
    let buffer: Buffer;
    if (typeof body.contentBase64 === 'string' && body.contentBase64.length > 0) {
      buffer = Buffer.from(body.contentBase64, 'base64');
    } else if (typeof body.content === 'string') {
      buffer = Buffer.from(body.content, 'utf-8');
    } else {
      res.status(400).json({ error: 'Provide content or contentBase64 to analyze' });
      return;
    }
    const result = analyzeDraftArtifact(buffer, filename, store, registry);
    res.json(result);
  });

  app.get('/api/intelligence/gaps', (_req: Request, res: Response) => {
    const matrix = relay.buildControlMatrix(registry, store);
    res.json({
      engine: 'local-deterministic-v1',
      external_calls_made: false,
      recommendations: buildGapRecommendations(matrix),
    });
  });

  // Verification
  app.get('/api/verify', async (_req: Request, res: Response) => {
    const result = await withStoreLock(() => {
      const verification = store.verifyAll();
      activity.record({
        category: 'verification',
        action: verification.overall ? 'store.verified' : 'store.verification_failed',
        summary: verification.overall
          ? `Store verification passed (${verification.count} objects, Merkle root ${verification.merkle_root?.slice(0, 10) ?? 'none'})`
          : `Store verification failed: ${verification.details.join('; ')}`,
      });
      return verification;
    });
    res.json(result);
  });

  app.post('/api/verify/package', (req: Request, res: Response) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const target = body.package ?? body;
    const result = verifySerializedPackage(target);
    res.json(result);
  });

  app.post('/api/verify/proof', (req: Request, res: Response) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const target = body.proof ?? body;
    res.json(verifyMerkleProof(target));
  });

  app.get('/api/verify/:id/proof', (req: Request, res: Response) => {
    const evidenceId = getParam(req.params.id);
    if (!SAFE_ID_PATTERN.test(evidenceId)) {
      res.status(400).json({ error: 'Invalid evidence ID format' });
      return;
    }
    const obj = store.get(evidenceId);
    if (!obj || !obj.chain_hash) {
      res.status(404).json({ error: 'Evidence object not found in chain' });
      return;
    }
    const leaves = store.chain.hashChain.entries.map((e) => e.chain_hash);
    const leafIndex = leaves.indexOf(obj.chain_hash);
    const proof = computeMerkleProof(leaves, leafIndex);
    if (!proof) {
      res.status(404).json({ error: 'Unable to construct Merkle proof for evidence object' });
      return;
    }
    res.json({
      evidence_id: obj.evidence_id,
      title: obj.title,
      chain_hash: obj.chain_hash,
      proof,
      verification: verifyMerkleProof(proof),
    });
  });

  app.get('/api/verify/:id', (req: Request, res: Response) => {
    const evidenceId = getParam(req.params.id);
    if (!SAFE_ID_PATTERN.test(evidenceId)) {
      res.status(400).json({ error: 'Invalid evidence ID format' });
      return;
    }
    const result = verifyEvidence(storeDir, evidenceId);
    if (!result.found) {
      res.status(404).json(result);
      return;
    }
    res.json(result);
  });

  // Key Registry & Lifecycle (PUBLIC metadata only — private keys never leave server)
  app.get('/api/keys', (_req: Request, res: Response) => {
    res.json({
      active_key_id: store.keyManager.getActiveKeyRecord()?.key_id ?? null,
      keys: store.keyManager.listPublicKeys(),
    });
  });

  app.post('/api/keys/rotate', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const label = typeof body.label === 'string' && body.label.trim() ? body.label.trim() : 'Rotated Signing Key';
    const record = await withStoreLock(() => {
      const created = store.keyManager.rotate(label);
      store.syncSignerFromKeyManager();
      activity.record({
        category: 'key',
        action: 'key.rotated',
        summary: `Rotated active Ed25519 signing key to ${created.key_id} (${created.label})`,
        resource_id: created.key_id,
      });
      return created;
    });
    res.status(201).json(record);
  });

  app.post('/api/keys/:keyId/revoke', async (req: Request, res: Response) => {
    const keyId = getParam(req.params.keyId);
    const body = (req.body ?? {}) as Record<string, unknown>;
    const reason = typeof body.reason === 'string' ? body.reason.trim() : 'Revoked by administrator';
    try {
      const record = await withStoreLock(() => {
        const revoked = store.keyManager.revoke(keyId, reason);
        store.syncSignerFromKeyManager();
        activity.record({
          category: 'key',
          action: 'key.revoked',
          summary: `Revoked signing key ${keyId}: ${revoked.revocation_reason}`,
          resource_id: keyId,
        });
        return revoked;
      });
      res.json({
        revoked: record,
        active_key_id: store.keyManager.getActiveKeyRecord()?.key_id ?? null,
      });
    } catch (err) {
      res.status(404).json({ error: err instanceof Error ? err.message : 'Key not found' });
    }
  });

  // Tamper-Evident Activity Log
  app.get('/api/activity', (req: Request, res: Response) => {
    const limit = Number(req.query.limit ?? 100);
    res.json({
      integrity: activity.verify(),
      events: activity.list(Number.isFinite(limit) ? limit : 100),
    });
  });

  // Risk Register
  app.get('/api/risks', (_req: Request, res: Response) => {
    res.json({ risks: risks.list() });
  });

  app.post('/api/risks', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const title = typeof body.title === 'string' ? body.title.trim() : '';
    const owner = typeof body.owner === 'string' ? body.owner.trim() : '';
    if (!title || !owner) {
      res.status(400).json({ error: 'Risk title and owner are required' });
      return;
    }
    const created = await withStoreLock(() => {
      const item = risks.create({
        title,
        category: typeof body.category === 'string' ? body.category.trim() : 'Operational',
        description: typeof body.description === 'string' ? body.description.trim() : '',
        likelihood: Number(body.likelihood ?? 3),
        impact: Number(body.impact ?? 3),
        residual_likelihood:
          body.residual_likelihood !== undefined ? Number(body.residual_likelihood) : undefined,
        residual_impact:
          body.residual_impact !== undefined ? Number(body.residual_impact) : undefined,
        owner,
        treatment_plan: typeof body.treatment_plan === 'string' ? body.treatment_plan.trim() : '',
        control_ids: parseControls(body.control_ids),
        review_date:
          typeof body.review_date === 'string' && body.review_date.trim()
            ? body.review_date.trim()
            : '2027-03-31',
      });
      activity.record({
        category: 'risk',
        action: 'risk.created',
        summary: `Logged risk "${item.title}" (score ${item.inherent_score}, ${item.severity})`,
        resource_id: item.risk_id,
      });
      return item;
    });
    res.status(201).json(created);
  });

  app.patch('/api/risks/:id', async (req: Request, res: Response) => {
    const riskId = getParam(req.params.id);
    const body = (req.body ?? {}) as Record<string, unknown>;
    const updated = await withStoreLock(() => {
      const item = risks.update(riskId, {
        status: typeof body.status === 'string' ? (body.status as RiskStatus) : undefined,
        treatment_plan: typeof body.treatment_plan === 'string' ? body.treatment_plan : undefined,
        owner: typeof body.owner === 'string' ? body.owner : undefined,
        residual_likelihood:
          body.residual_likelihood !== undefined ? Number(body.residual_likelihood) : undefined,
        residual_impact:
          body.residual_impact !== undefined ? Number(body.residual_impact) : undefined,
      });
      if (item) {
        activity.record({
          category: 'risk',
          action: 'risk.updated',
          summary: `Updated risk "${item.title}" status to ${item.status}`,
          resource_id: riskId,
        });
      }
      return item;
    });
    if (!updated) {
      res.status(404).json({ error: 'Risk not found' });
      return;
    }
    res.json(updated);
  });

  app.delete('/api/risks/:id', async (req: Request, res: Response) => {
    const riskId = getParam(req.params.id);
    const ok = await withStoreLock(() => {
      const deleted = risks.delete(riskId);
      if (deleted) {
        activity.record({
          category: 'risk',
          action: 'risk.deleted',
          summary: `Deleted risk ${riskId}`,
          resource_id: riskId,
        });
      }
      return deleted;
    });
    if (!ok) {
      res.status(404).json({ error: 'Risk not found' });
      return;
    }
    res.json({ deleted: true });
  });

  // Audit Engagements & Findings
  app.get('/api/audits', (_req: Request, res: Response) => {
    res.json({ audits: audits.list() });
  });

  app.post('/api/audits', async (req: Request, res: Response) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const name = typeof body.name === 'string' ? body.name.trim() : '';
    if (!name) {
      res.status(400).json({ error: 'Audit engagement name is required' });
      return;
    }
    const fw =
      body.framework === 'SOC2' || body.framework === 'ISO27001'
        ? body.framework
        : 'SOC2 + ISO27001';
    const created = await withStoreLock(() => {
      const item = audits.createAudit({
        name,
        framework: fw,
        auditor_firm:
          typeof body.auditor_firm === 'string' ? body.auditor_firm.trim() : 'External Auditor',
        period_start:
          typeof body.period_start === 'string' ? body.period_start.trim() : '2026-01-01',
        period_end: typeof body.period_end === 'string' ? body.period_end.trim() : '2026-12-31',
        scope: typeof body.scope === 'string' ? body.scope.trim() : '',
      });
      activity.record({
        category: 'audit',
        action: 'audit.created',
        summary: `Created audit engagement "${item.name}" (${item.framework})`,
        resource_id: item.audit_id,
      });
      return item;
    });
    res.status(201).json(created);
  });

  app.patch('/api/audits/:id/status', async (req: Request, res: Response) => {
    const auditId = getParam(req.params.id);
    const statusRaw = String((req.body as Record<string, unknown>)?.status ?? '');
    if (!['planning', 'fieldwork', 'review', 'completed'].includes(statusRaw)) {
      res.status(400).json({ error: 'Invalid audit status' });
      return;
    }
    const updated = await withStoreLock(() => {
      const item = audits.updateAuditStatus(auditId, statusRaw as AuditStatus);
      if (item) {
        activity.record({
          category: 'audit',
          action: 'audit.status_changed',
          summary: `Moved audit "${item.name}" to ${statusRaw}`,
          resource_id: auditId,
        });
      }
      return item;
    });
    if (!updated) {
      res.status(404).json({ error: 'Audit engagement not found' });
      return;
    }
    res.json(updated);
  });

  app.post('/api/audits/:id/findings', async (req: Request, res: Response) => {
    const auditId = getParam(req.params.id);
    const body = (req.body ?? {}) as Record<string, unknown>;
    const title = typeof body.title === 'string' ? body.title.trim() : '';
    const controlId = typeof body.control_id === 'string' ? body.control_id.trim() : '';
    if (!title || !controlId) {
      res.status(400).json({ error: 'Finding title and control ID are required' });
      return;
    }
    const sevRaw = String(body.severity ?? 'medium');
    const severity: FindingSeverity = ['observation', 'low', 'medium', 'high'].includes(sevRaw)
      ? (sevRaw as FindingSeverity)
      : 'medium';

    const finding = await withStoreLock(() => {
      const created = audits.addFinding(auditId, {
        control_id: controlId,
        title,
        description: typeof body.description === 'string' ? body.description.trim() : '',
        severity,
        owner: typeof body.owner === 'string' ? body.owner.trim() : 'Unassigned',
        corrective_action:
          typeof body.corrective_action === 'string' ? body.corrective_action.trim() : '',
        due_date:
          typeof body.due_date === 'string' && body.due_date.trim()
            ? body.due_date.trim()
            : '2027-01-31',
      });
      if (created) {
        activity.record({
          category: 'audit',
          action: 'finding.created',
          summary: `Logged ${severity} finding "${title}" on ${controlId}`,
          resource_id: created.finding_id,
        });
      }
      return created;
    });
    if (!finding) {
      res.status(404).json({ error: 'Audit engagement not found' });
      return;
    }
    res.status(201).json(finding);
  });

  app.patch('/api/audits/:auditId/findings/:findingId', async (req: Request, res: Response) => {
    const auditId = getParam(req.params.auditId);
    const findingId = getParam(req.params.findingId);
    const statusRaw = String((req.body as Record<string, unknown>)?.status ?? '');
    if (!['open', 'in_progress', 'remediated', 'accepted'].includes(statusRaw)) {
      res.status(400).json({ error: 'Invalid finding status' });
      return;
    }
    const updated = await withStoreLock(() => {
      const f = audits.updateFindingStatus(auditId, findingId, statusRaw as FindingStatus);
      if (f) {
        activity.record({
          category: 'audit',
          action: 'finding.updated',
          summary: `Marked finding "${f.title}" as ${statusRaw}`,
          resource_id: findingId,
        });
      }
      return f;
    });
    if (!updated) {
      res.status(404).json({ error: 'Finding not found' });
      return;
    }
    res.json(updated);
  });

  // Initialize/reset store
  app.post('/api/init', async (_req: Request, res: Response) => {
    const payload = await withStoreLock(() => {
      store.reset();
      collectors.reset();
      lifecycle.reset();
      alertsEngine.reset();
      relay.reset(true);
      risks.reset();
      audits.reset();
      activity.reset();
      activity.record({
        category: 'system',
        action: 'store.initialized',
        summary: `Initialized fresh store with signing key ${store.keyManager.getActiveKeyRecord()?.key_id ?? 'unknown'}`,
      });
      return {
        initialized: true,
        public_key: store.signer.publicKeyHex(),
        active_key_id: store.keyManager.getActiveKeyRecord()?.key_id ?? null,
        tip: store.chain.tip(),
        count: 0,
      };
    });
    res.json(payload);
  });

  // Ingest evidence
  app.post('/api/ingest', async (req: Request, res: Response) => {
    const body = req.body as Record<string, unknown> | undefined;
    if (!body || typeof body !== 'object') {
      res.status(400).json({ error: 'Invalid request body' });
      return;
    }

    const mode = body.mode === 'metadata' ? 'metadata' : 'file';
    const controlIds = parseControls(body.control_ids ?? body.controls);
    const evidenceType = typeof body.evidence_type === 'string' ? body.evidence_type.trim() : '';
    const title = typeof body.title === 'string' ? body.title.trim() : '';
    const description = typeof body.description === 'string' ? body.description.trim() : '';
    const supersedesId =
      typeof body.supersedes_id === 'string' && body.supersedes_id.trim()
        ? body.supersedes_id.trim()
        : null;
    const requestId =
      typeof body.request_id === 'string' && body.request_id.trim() ? body.request_id.trim() : null;

    if (controlIds.length === 0 || !evidenceType || !title) {
      res.status(400).json({ error: 'Control IDs, evidence type, and title are required' });
      return;
    }

    let buffer: Buffer;
    let source: string;
    let collector: string;
    let baseMetadata: Record<string, unknown>;

    if (mode === 'metadata') {
      const data = body.data;
      if (!data || typeof data !== 'object' || Array.isArray(data)) {
        res.status(400).json({ error: 'Structured snapshot must be a JSON object' });
        return;
      }
      const sorted: Record<string, unknown> = {};
      for (const key of Object.keys(data as Record<string, unknown>).sort()) {
        sorted[key] = (data as Record<string, unknown>)[key];
      }
      buffer = Buffer.from(JSON.stringify(sorted, null, 2), 'utf-8');
      source = typeof body.source === 'string' && body.source.trim() ? body.source.trim() : 'metadata';
      collector = 'MetadataCollector';
      baseMetadata = { keys: Object.keys(data as Record<string, unknown>) };
    } else {
      const filename =
        typeof body.filename === 'string' && body.filename.trim()
          ? path.basename(body.filename.trim())
          : 'evidence.txt';
      if (typeof body.contentBase64 === 'string' && body.contentBase64.length > 0) {
        buffer = Buffer.from(body.contentBase64, 'base64');
      } else if (typeof body.content === 'string') {
        buffer = Buffer.from(body.content, 'utf-8');
      } else {
        res.status(400).json({ error: 'Evidence file content is required' });
        return;
      }
      if (buffer.length === 0) {
        res.status(400).json({ error: 'Evidence file content cannot be empty' });
        return;
      }
      source = filename;
      collector = 'FileCollector';
      baseMetadata = {};
    }

    try {
      const created = await withStoreLock(() => {
        const previousObj = supersedesId ? store.get(supersedesId) : undefined;
        const version =
          typeof body.version === 'string' && body.version.trim()
            ? body.version.trim()
            : previousObj
              ? nextVersionString(previousObj.version)
              : '1.0';

        const metadata: Record<string, unknown> = { ...baseMetadata };
        if (previousObj) {
          metadata.supersedes_id = previousObj.evidence_id;
          metadata.supersedes_title = previousObj.title;
        }
        if (requestId) {
          metadata.request_id = requestId;
        }
        const activeKey = store.keyManager.getActiveKeyRecord();
        if (activeKey) {
          metadata.key_id = activeKey.key_id;
        }

        const obj = store.ingestBytes(buffer, {
          controlIds,
          evidenceType,
          title,
          description,
          source,
          collector,
          metadata,
          version,
        });

        if (requestId) {
          relay.fulfillRequest(requestId, obj.evidence_id);
        }

        activity.record({
          category: 'evidence',
          action: previousObj ? 'evidence.version_added' : 'evidence.ingested',
          summary: `Signed "${obj.title}" (v${obj.version}) for ${controlIds.join(', ')}`,
          resource_id: obj.evidence_id,
        });

        return obj.toDict();
      });

      res.status(201).json(created);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to ingest evidence' });
    }
  });

  // Export self-contained audit package including Merkle root, public keys, control matrix, and risks
  app.get('/api/export', async (_req: Request, res: Response) => {
    const pkg = await withStoreLock(() => {
      const basePkg = store.buildAuditPackage();
      const matrix = relay.buildControlMatrix(registry, store);
      activity.record({
        category: 'export',
        action: 'audit_package.exported',
        summary: `Exported auditor package (${basePkg.audit_report.evidence_count} artifacts, Merkle ${basePkg.audit_report.merkle_root?.slice(0, 10) ?? 'none'})`,
      });
      return {
        ...basePkg,
        audit_report: {
          ...basePkg.audit_report,
          control_matrix: matrix.map((m) => ({
            control_id: m.id,
            framework: m.framework,
            title: m.title,
            owner: m.owner,
            cadence: m.cadence,
            freshness: m.freshness,
            evidence_count: m.evidence_count,
            latest_collected_at: m.latest_collected_at,
          })),
          open_findings: audits
            .list()
            .flatMap((a) => a.findings.filter((f) => f.status !== 'remediated'))
            .map((f) => ({
              audit_finding: f.title,
              control_id: f.control_id,
              severity: f.severity,
              status: f.status,
              owner: f.owner,
              due_date: f.due_date,
            })),
        },
      };
    });
    res.json(pkg);
  });

  // Public-safe full store backup (excludes private signing keys) and independent verifier
  app.get('/api/backup', async (_req: Request, res: Response) => {
    try {
      const bundle = await withStoreLock(() => {
        const built = buildBackupBundle(storeDir, VERSION);
        activity.record({
          category: 'export',
          action: 'backup.exported',
          summary: `Exported public-safe full store backup (${built.files.length} files, private keys excluded)`,
        });
        return built;
      });
      res.json(bundle);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to build backup bundle' });
    }
  });

  app.post('/api/backup/verify', (req: Request, res: Response) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const target = body.backup ?? body;
    const result = verifyBackupBundle(target);
    res.json(result);
  });

  // JSON 404 catch-all for unknown API routes (never leaks SPA HTML)
  app.use('/api', (_req: Request, res: Response) => {
    res.status(404).json({ error: 'API route not found' });
  });

  // JSON error handler so unhandled API errors never return opaque HTML
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    const message = err instanceof Error ? err.message : 'Internal server error';
    console.error('[EvidenceOps API Error]', err);
    if (!res.headersSent) {
      res.status(500).json({ error: 'Internal server error', detail: message });
    }
  });

  return app;
}
