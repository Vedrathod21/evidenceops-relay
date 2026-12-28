import fs from 'node:fs';
import path from 'node:path';
import express, { type Request, type Response } from 'express';

import { createApiApp } from './src/serverApp.ts';

const PORT = Number(process.env.PORT ?? 3000);
const HOST = '0.0.0.0';

async function start(): Promise<void> {
  const app = createApiApp();
  const isProd = process.env.NODE_ENV === 'production';

  if (isProd) {
    const distDir = path.resolve('dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get('*', (_req: Request, res: Response) => {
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
