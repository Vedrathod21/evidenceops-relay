# Development Guide

## Project Structure

- `server.ts` — Express API (`v1` aliased at `/api/v1/*`), Vite dev middleware, static `dist/` serving in production.
- `src/evidenceops/` — Domain core, cryptography, key management, plugin collectors, lifecycle sidecar, compliance controls, relay requests, risk register, audits, activity log, local intelligence, and verifiers.
- `src/components/` — React 19 UI views styled with Tailwind CSS v4 (dual Light/Dark themes).
- `tests/core.test.ts` — Native `node:test` verification suite.

## Extending Collectors Without Modifying Core

Register a new plugin with `CollectorRegistry.register()`:

```ts
collectors.register({
  collectorId: 'iam_policy_export',
  displayName: 'IAM Policy Export',
  description: 'Captures least-privilege IAM policy snapshots.',
  supportedFormats: ['json'],
  mode: 'snapshot',
  collect(store, input) {
    const payload = Buffer.from(JSON.stringify(input.data ?? {}, null, 2), 'utf-8');
    return store.ingestBytes(payload, {
      controlIds: input.controlIds,
      evidenceType: input.evidenceType,
      title: input.title,
      source: input.source ?? 'iam.json',
      collector: 'collector:iam_policy_export',
    });
  },
});
```

## Non-Negotiable Coding Rules

1. Use native Node 22 type-strippable TypeScript (`import type`, no enums/parameter properties, explicit `.ts` extensions in backend imports).
2. Never mutate signed evidence objects, `content/`, `meta/`, or `chain.json`. Store operational annotations in `evidence_lifecycle.json` or create a new versioned record with `supersedes_id`.
3. Never expose private signing keys in API responses, logs, or exported packages.
4. Keep `npm test`, `npm run lint`, and `npm run build` green before finishing any change.
