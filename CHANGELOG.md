# Changelog

## 1.6.0 — 2026-12-28

### Added
- **In-App Merkle Proof Export & Verification**: Added a one-click **Merkle Proof** download button inside the Evidence Ledger detail pane (`src/App.tsx`) and automatic Merkle inclusion proof detection and verification inside **Verifier** (`src/components/VerifierView.tsx`).

## 1.5.0 — 2026-12-28

### Added
- **Binary Merkle Inclusion Proofs** (`src/evidenceops/crypto.ts`): Added `computeMerkleProof()` and `verifyMerkleProof()` matching the domain-separated binary SHA-256 Merkle tree so external auditors can prove single-artifact inclusion in O(log n) steps without downloading the full store.
- **Safe Non-Destructive Backup Restore** (`src/evidenceops/backup.ts`): Added `restoreBackupBundle()` verifying manifest integrity first, refusing non-empty target directories, confining all writes inside the target directory, and excluding private keys.
- **API, CLI & Consolidated Report**: Added `GET /api/v1/verify/:id/proof`, `POST /api/v1/verify/proof`, CLI commands `proof`, `verify-proof`, and `restore-backup`, plus [`MASTER_REPORT.md`](./MASTER_REPORT.md).

## 1.4.0 — 2026-12-28

### Added
- **Public-Safe Full Store Backup & Verifier** (`src/evidenceops/backup.ts`): Exports non-secret store files (`chain.json`, workflow sidecars, `meta/*.json`, and base64 `content/*` binaries) with a SHA-256 manifest while strictly excluding `.keys/*.pem` private signing keys, plus independent in-memory verification (`verifyBackupBundle`).
- **API, CLI & UI Integration**: Added `GET /api/v1/backup`, `POST /api/v1/backup/verify`, CLI commands `backup --out <file.json>` and `verify-backup <file.json>`, and a **Download Full Backup** button plus automatic backup manifest verification inside **Verifier**.
- **Constant-Memory File Hashing** (`src/evidenceops/crypto.ts`): Replaced buffered `fs.readFileSync` inside `sha256File()` with chunked 64 KiB streaming reads for large evidence artifacts.

## 1.3.0 — 2026-12-28

### Added
- **Compliance Alerts Engine** (`src/evidenceops/alerts.ts`, `src/components/AlertsView.tsx`): Deterministic on-demand alert evaluation covering integrity failures, revoked keys, missing/aging controls, expiring evidence, overdue collection requests, overdue audit findings, overdue risk reviews, and failed collector runs, with persistent acknowledgments (`alerts_state.json`) and zero uncontrolled background jobs.
- **Standalone Node.js 22 CLI** (`src/cli.ts`, `npm run cli`): Restored CLI commands (`verify`, `list`, `controls`, `alerts`, `export --out <dir>`, `verify-package <file.json>`).
- **Printable Executive Compliance Report** (`src/evidenceops/report.ts`, `GET /api/v1/reports/executive`): HTML-escaped print-ready compliance report download for saving as PDF in any browser without requiring external PDF/DOCX binaries.
- **UI Completions**: Added **Collectors** tab (`CollectorsView.tsx`), **Alerts & Report** tab (`AlertsView.tsx`), non-destructive **Lifecycle & Review Overlay** editor inside the Evidence Ledger (`EvidenceLifecyclePanel.tsx`), inline cross-framework control references inside `ControlMatrixView.tsx`, and collector filter inside the Evidence Ledger.

## 1.2.0 — 2026-12-28

### Added (Enterprise Platform Evolution)
- **Plugin Collector Framework** (`src/evidenceops/collectors.ts`): Added `CollectorRegistry` with unique collector IDs, built-in plugins (`file_artifact`, `json_snapshot`, `csv_export`, `config_snapshot`, `system_log`), persistent execution logs (`collector_runs.json`), error tracking, and post-ingestion SHA-256 verification.
- **Non-Destructive Evidence Lifecycle Overlay** (`src/evidenceops/lifecycle.ts`): Added `EvidenceLifecycleManager` sidecar (`evidence_lifecycle.json`) supporting categories, tags, owners, expiration dates, retention policies, approval status, review history, and archival without modifying immutable signed evidence or hashes.
- **Cross-Framework Control References** (`src/evidenceops/controls.ts`): Added catalog version (`2026.1`) and informational cross-mappings to NIST CSF, CIS Controls, GDPR, HIPAA, and PCI DSS.
- **API Versioning & Hardening** (`server.ts`): Added `/api/v1/*` alias routing, `/api/health`, `X-Request-Id` correlation headers, mutation rate limiting (`X-RateLimit-*`), strict ID format validation on evidence routes, evidence search/filter query parameters (`q`, `type`, `collector`, `tag`, `status`), lifecycle endpoints, collector execution endpoints, and framework catalog endpoint.
- **Complete Documentation Suite**: Replaced legacy Python `README.md` and added `API.md`, `INSTALLATION.md`, `CONFIGURATION.md`, `DEVELOPMENT.md`, `DEPLOYMENT.md`, and `CONTRIBUTING.md`; updated `ARCHITECTURE.md`, `SECURITY.md`, and `ROADMAP.md` with Mermaid diagrams and migration guidance.

## 1.1.0 — 2026-12-28

### Added (P0 Security & Integrity)
- Strict chain-to-object consistency verification (payload hash match, `previous_chain_hash` match, orphan/dangling/duplicate checks).
- Domain-separated SHA-256 Merkle root commitment in verification and exported audit packages.
- Persistent `KeyManager` with Ed25519 key rotation, revocation, and public-only key registry.
- Atomic `fsync` + rename file writes (`writeFileAtomic`) and serialized mutation locking (`withStoreLock`).
- Tamper-evident, hash-chained `ActivityLog` for operational and security events.
- Duplicate SHA-256 content detection at inspection and pre-ingestion time.

### Added (P1–P2 Enterprise Platform)
- Enterprise Risk Register (`risk.ts` + UI view) with 1–5 likelihood × impact scoring, residual risk, treatment plans, and CSV export.
- Audit Engagements & Findings tracker (`audit.ts` + UI view) with corrective action tracking.
- Local deterministic Compliance Intelligence Engine (`intelligence.ts`) for pre-ingestion classification, quality checks (including screenshot warnings), and control gap recommendations — zero external API calls.
- Keys & Activity security view and Light/Dark theme switching (`@custom-variant dark`).

### Verified
- Full Node.js `node:test` suite covering original Python parity, demo store verification, tamper detection, key lifecycle, activity log integrity, risks, audits, and local intelligence.
