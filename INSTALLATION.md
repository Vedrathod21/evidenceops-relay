# Installation Guide

## Prerequisites

- **Node.js** `>= 22.0.0` (required for native TypeScript execution in `node server.ts` and `node --test`)
- **npm** `>= 10.0.0`

No Python runtime is required; the original Python v1.0.0 repository has been migrated to Node.js 22 while retaining full cryptographic parity with `demo/store/chain.json`.

## Install & Run Locally

```bash
npm install
cp .env.example .env
npm run dev
```

Visit `http://localhost:3000`.

## Run Verification Suite

```bash
npm test
npm run lint
npm run build
```

## Reset Demo Store (Optional)

Use the **Initialize / Reset** action in the workspace or call `POST /api/v1/init` (note: this clears existing evidence records and rotates to a fresh signing key).
