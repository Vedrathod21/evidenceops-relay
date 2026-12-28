import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Express } from 'express';

import { createApiApp } from './serverApp.ts';

declare const __EMBEDDED_DEMO_STORE__: Record<string, string> | undefined;

const EMBEDDED_SEED: Record<string, string> | undefined =
  typeof __EMBEDDED_DEMO_STORE__ === 'object' && __EMBEDDED_DEMO_STORE__ !== null
    ? __EMBEDDED_DEMO_STORE__
    : undefined;

let cachedApp: Express | null = null;

function getApp(): Express {
  if (!cachedApp) {
    cachedApp = createApiApp({ embeddedSeed: EMBEDDED_SEED });
  }
  return cachedApp;
}

function normalizeRequestUrl(req: IncomingMessage): void {
  const currentUrl = req.url ?? '/';
  if (currentUrl === '/api/index' || currentUrl.startsWith('/api/index?')) {
    const originalHeader =
      req.headers['x-vercel-original-url'] ??
      req.headers['x-forwarded-uri'] ??
      req.headers['x-matched-path'];
    if (typeof originalHeader === 'string' && originalHeader.startsWith('/api/') && !originalHeader.startsWith('/api/index')) {
      req.url = originalHeader;
      return;
    }
    const qIndex = currentUrl.indexOf('?');
    if (qIndex !== -1) {
      const params = new URLSearchParams(currentUrl.slice(qIndex + 1));
      const rewrittenPath = params.get('path') ?? params.get('__path');
      if (rewrittenPath) {
        params.delete('path');
        params.delete('__path');
        const rest = params.toString();
        const normalized = rewrittenPath.startsWith('/') ? rewrittenPath : `/${rewrittenPath}`;
        req.url = `/api${normalized}${rest ? `?${rest}` : ''}`;
      }
    }
  }
}

export default function handler(req: IncomingMessage, res: ServerResponse): void {
  try {
    normalizeRequestUrl(req);
    const app = getApp();
    app(req, res);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Serverless API initialization failed';
    console.error('[EvidenceOps Vercel Handler Error]', err);
    if (!res.headersSent) {
      res.statusCode = 500;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(
        JSON.stringify({
          error: 'API initialization failed',
          detail: message,
        }),
      );
    }
  }
}
