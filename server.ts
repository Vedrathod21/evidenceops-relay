import fs from 'node:fs';
import path from 'node:path';
import express, { type Request, type Response } from 'express';

import { FileCollector, MetadataCollector } from './src/evidenceops/collectors.ts';
import { ControlRegistry } from './src/evidenceops/controls.ts';
import { EvidenceStore } from './src/evidenceops/core.ts';
import { verifyEvidence } from './src/evidenceops/verify.ts';

const PORT = Number(process.env.PORT ?? 3000);
const HOST = '0.0.0.0';
const STORE_DIR = path.resolve(process.env.EVIDENCE_STORE_DIR ?? './demo/store');

const store = new EvidenceStore(STORE_DIR);
const registry = new ControlRegistry();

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

function isLikelyText(buf: Buffer): boolean {
  const sampleLen = Math.min(buf.length, 4096);
  for (let i = 0; i < sampleLen; i += 1) {
    if (buf[i] === 0) {
      return false;
    }
  }
  return true;
}

const app = express();
app.use(express.json({ limit: '10mb' }));

// Controls catalogue (maps to `evidenceops controls`)
app.get('/api/controls', (req: Request, res: Response) => {
  const framework = typeof req.query.framework === 'string' ? req.query.framework.trim() : '';
  const controls = framework ? registry.byFramework(framework) : registry.listAll();
  res.json({ controls });
});

// Chain metadata + verification snapshot
app.get('/api/chain', (_req: Request, res: Response) => {
  const verification = store.verifyAll();
  res.json({
    public_key: store.signer.publicKeyHex(),
    tip: store.chain.tip(),
    chain: store.chain.hashChain.toDict(),
    verification,
  });
});

// List evidence (maps to `evidenceops list [--control ID]`)
app.get('/api/evidence', (req: Request, res: Response) => {
  const controlId = typeof req.query.control === 'string' ? req.query.control.trim() : '';
  const items = store.listEvidence(controlId || null).map((obj) => obj.toDict());
  res.json({
    evidence: items,
    count: items.length,
    tip: store.chain.tip(),
  });
});

// Get single evidence object + content preview
app.get('/api/evidence/:id', (req: Request, res: Response) => {
  const evidenceId = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const obj = store.get(evidenceId);
  if (!obj) {
    res.status(404).json({ error: 'Evidence object not found' });
    return;
  }
  const content = store.readContent(evidenceId);
  const preview =
    content !== null && isLikelyText(content) ? content.toString('utf-8').slice(0, 16000) : null;
  res.json({
    evidence: obj.toDict(),
    content_preview: preview,
    content_available: content !== null,
  });
});

// Verify whole store (maps to `evidenceops verify`)
app.get('/api/verify', (_req: Request, res: Response) => {
  const result = store.verifyAll();
  res.json(result);
});

// Verify single evidence object (maps to `verify_evidence`)
app.get('/api/verify/:id', (req: Request, res: Response) => {
  const evidenceId = Array.isArray(req.params.id) ? req.params.id[0] : req.params.id;
  const result = verifyEvidence(STORE_DIR, evidenceId);
  if (!result.found) {
    res.status(404).json(result);
    return;
  }
  res.json(result);
});

// Initialize/reset store (maps to `evidenceops init`)
app.post('/api/init', (_req: Request, res: Response) => {
  store.reset();
  res.json({
    initialized: true,
    public_key: store.signer.publicKeyHex(),
    tip: store.chain.tip(),
    count: 0,
  });
});

// Ingest evidence (maps to `evidenceops ingest` via FileCollector or MetadataCollector)
app.post('/api/ingest', (req: Request, res: Response) => {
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

  if (controlIds.length === 0) {
    res.status(400).json({ error: 'At least one control ID is required' });
    return;
  }
  if (!evidenceType) {
    res.status(400).json({ error: 'evidence_type is required' });
    return;
  }
  if (!title) {
    res.status(400).json({ error: 'title is required' });
    return;
  }

  try {
    if (mode === 'metadata') {
      const data = body.data;
      if (!data || typeof data !== 'object' || Array.isArray(data)) {
        res.status(400).json({ error: 'data must be a JSON object for metadata collector' });
        return;
      }
      const source = typeof body.source === 'string' && body.source.trim() ? body.source.trim() : 'metadata';
      const obj = new MetadataCollector(store).collect(
        data as Record<string, unknown>,
        controlIds,
        evidenceType,
        title,
        description,
        source,
      );
      res.status(201).json(obj.toDict());
      return;
    }

    const filename =
      typeof body.filename === 'string' && body.filename.trim()
        ? path.basename(body.filename.trim())
        : 'evidence.txt';
    let buffer: Buffer;
    if (typeof body.contentBase64 === 'string' && body.contentBase64.length > 0) {
      buffer = Buffer.from(body.contentBase64, 'base64');
    } else if (typeof body.content === 'string') {
      buffer = Buffer.from(body.content, 'utf-8');
    } else {
      res.status(400).json({ error: 'File content is required' });
      return;
    }

    if (buffer.length === 0) {
      res.status(400).json({ error: 'File content cannot be empty' });
      return;
    }

    const obj = new FileCollector(store).collectBuffer(
      buffer,
      filename,
      controlIds,
      evidenceType,
      title,
      description,
    );
    res.status(201).json(obj.toDict());
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Failed to ingest evidence';
    res.status(400).json({ error: message });
  }
});

// Export self-contained audit package (maps to `evidenceops export`)
app.get('/api/export', (_req: Request, res: Response) => {
  const pkg = store.buildAuditPackage();
  res.json(pkg);
});

async function start(): Promise<void> {
  const isProd = process.env.NODE_ENV === 'production';

  if (isProd) {
    const distDir = path.resolve('dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get('*', (req: Request, res: Response) => {
        if (req.path.startsWith('/api/')) {
          res.status(404).json({ error: 'API route not found' });
          return;
        }
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, HOST, () => {
    console.log(`EvidenceOps Relay running on http://${HOST}:${PORT}`);
  });
}

start().catch((err) => {
  console.error('Failed to start EvidenceOps Relay:', err);
  process.exit(1);
});
