# Deployment Guide

## Build & Start

```bash
npm install
npm run build
NODE_ENV=production PORT=3000 EVIDENCE_STORE_DIR=/var/lib/evidenceops/store npm start
```

Verify readiness with `GET /api/v1/health`.

## Production Hardening Checklist

1. **Authentication & RBAC**: Put an SSO/OAuth reverse proxy or integrated auth layer in front of `/api/*` before exposing externally.
2. **External Secret Management**: Inject `EVIDENCEOPS_SIGNING_KEY_PEM` from KMS/Vault/Secret Manager instead of relying on container-local `.keys/` files.
3. **Persistent Storage & Backups**: Mount `EVIDENCE_STORE_DIR` on durable encrypted storage with scheduled snapshots and periodic offline `GET /api/v1/export` archives.
4. **TLS Termination**: Terminate HTTPS at the load balancer or reverse proxy and enable HSTS.
5. **Trusted Timestamping**: Integrate RFC 3161 TSA or external Merkle root anchoring if legal non-repudiation is required.

## Database & Object Storage Evolution Plan

The current flat JSON + binary file store maximizes offline portability and zero-infrastructure deployment. For high-volume multi-tenant enterprise deployments:

- **Metadata**: Migrate `controls`, `relay_requests`, `evidence_lifecycle`, `risks`, `audits`, `findings`, `collector_runs`, and `activity_log` to PostgreSQL with tenant-scoped row-level security.
- **Binaries**: Store immutable `content/<evidence_id>` artifacts in S3-compatible storage with Object Lock / WORM retention enabled.
- **Compatibility**: Keep `chain.json` + exported audit package format unchanged so independent offline auditors can verify exported bundles without database access.

## Vercel Deployment (Serverless Preview / Demo)

The repository includes `vercel.json`, `api/index.mjs`, `src/serverApp.ts`, and `.gitignore` configured for Node.js `22.x` on Vercel:

1. Push the repository to GitHub (confirm `demo/store/.keys/` and `*.pem` are excluded by `.gitignore`).
2. Import the repository in Vercel and keep defaults from `vercel.json`:
   - **Framework Preset**: Vite
   - **Build Command**: `npm run build`
   - **Output Directory**: `dist`
   - **Node.js Version**: `22.x` (declared in `package.json` `engines`)
3. *(Optional)* Add `EVIDENCEOPS_SIGNING_KEY_PEM` in Vercel Project Settings → Environment Variables to pin a consistent Ed25519 signing key across cold starts (use single-line `\n`-escaped PEM format).
4. Deploy, then verify readiness at `https://<your-domain>/api/v1/health` (expect `runtime: "vercel-serverless"`).

### Important Serverless Boundaries

- **Ephemeral `/tmp` Storage**: Vercel's deployment bundle (`/var/task`) is read-only. On cold start, `resolveWritableStoreDir()` copies `demo/store` (excluding `.keys/` and `*.pem`) into `/tmp/evidenceops-store`. Writes (new evidence, risks, audits, key rotations) survive only while that warm serverless instance lives and **reset on cold starts or across concurrent instances**. Use PostgreSQL + S3 Object Lock for durable multi-user SaaS storage.
- **Request Payload Limit**: Vercel serverless functions cap HTTP request bodies at ~4.5 MB, regardless of Express's local `10mb` JSON parser limit.
- **Authentication**: There is no built-in login/RBAC layer yet; protect sensitive deployments with Vercel Deployment Protection or an upstream SSO/OAuth proxy.

