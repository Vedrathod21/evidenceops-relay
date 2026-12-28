# EvidenceOps Relay — REST API Reference (`v1`)

All endpoints are served under `/api/*` and aliased identically under `/api/v1/*`.

Every response includes:
- `X-Request-Id` — unique correlation UUID
- `X-Content-Type-Options: nosniff`
- `Referrer-Policy: strict-origin-when-cross-origin`

Mutating routes (`POST`, `PATCH`, `DELETE`) include in-memory rate-limit headers (`X-RateLimit-Limit`, `X-RateLimit-Remaining`, default 120 writes/minute per client IP).

> **Authentication Note**: This preview runtime does not enforce user sign-in or RBAC yet. Place the server behind an authenticating proxy or implement SSO/RBAC before public deployment.

## Health & Overview

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/v1/health` | Service status, version, evidence count, collector count, catalog version. |
| `GET` | `/api/v1/overview` | Executive dashboard summary (verification, control coverage, risks, audits, open requests, active alerts count, gap recommendations). |
| `GET` | `/api/v1/alerts` | Evaluate deterministic compliance alerts across integrity, keys, controls, expirations, requests, findings, risks, and collector failures. |
| `POST` | `/api/v1/alerts/:id/ack` | Acknowledge a compliance alert persistently in `alerts_state.json`. |
| `GET` | `/api/v1/reports/executive` | Download a self-contained, HTML-escaped printable executive compliance report (Print → Save as PDF). |

## Controls & Frameworks

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/v1/controls/frameworks` | Primary and informational cross-reference frameworks (`SOC2`, `ISO27001`, `NIST_CSF`, `CIS`, `GDPR`, `HIPAA`, `PCI_DSS`). |
| `GET` | `/api/v1/controls?framework=SOC2` | List controls optionally filtered by primary or cross-reference framework. |
| `GET` | `/api/v1/matrix?framework=SOC2` | Control freshness matrix with owners, cadence, and evidence coverage counts. |
| `PATCH` | `/api/v1/controls/:id/governance` | Update control owner, email, or review cadence (`continuous`, `monthly`, `quarterly`, `annual`). |

## Evidence & Lifecycle

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/v1/evidence` | List evidence. Query filters: `control`, `q`, `type`, `collector`, `tag`, `status`. |
| `GET` | `/api/v1/evidence/:id` | Retrieve evidence metadata, text preview, duplicate matches, version lineage, and lifecycle record. |
| `GET` | `/api/v1/evidence/:id/lifecycle` | Read non-destructive lifecycle metadata (category, tags, owner, expiration, retention, approval status, review history). |
| `PATCH` | `/api/v1/evidence/:id/lifecycle` | Update lifecycle sidecar record without modifying signed evidence bytes or hashes. |
| `POST` | `/api/v1/ingest` | Ingest file (`mode: "file"`) or structured JSON snapshot (`mode: "metadata"`), hash, chain, and sign with active Ed25519 key. |
| `POST` | `/api/v1/init` | Reset store and rotate to a fresh signing key. |

## Plugin Collectors

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/v1/collectors` | List registered collector plugins (`file_artifact`, `json_snapshot`, `csv_export`, `config_snapshot`, `system_log`). |
| `GET` | `/api/v1/collectors/runs?limit=50` | Retrieve recent collector execution logs with status, errors, and post-ingestion integrity check. |
| `POST` | `/api/v1/collectors/:id/run` | Execute a collector plugin to validate, ingest, hash, sign, and verify an artifact. |

## Verification & Export

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/v1/chain` | Raw hash chain, public key, active key ID, Merkle root, and verification summary. |
| `GET` | `/api/v1/verify` | Run full store verification (chain links, chain-to-object consistency, Ed25519 signatures, SHA-256 content hashes, revoked keys). |
| `GET` | `/api/v1/verify/:id` | Verify a single evidence object. |
| `GET` | `/api/v1/verify/:id/proof` | Generate an O(log n) domain-separated binary Merkle inclusion proof for a single evidence object. |
| `POST` | `/api/v1/verify/proof` | Independently verify a Merkle inclusion proof against its expected Merkle root. |
| `POST` | `/api/v1/verify/package` | Independently verify an uploaded serialized audit package JSON. |
| `GET` | `/api/v1/export` | Export self-contained audit package including chain, Merkle root, public key registry, control matrix, and open findings. |
| `GET` | `/api/v1/backup` | Export public-safe full store backup bundle (base64 content + sidecars + SHA-256 manifest, excluding `.keys/*.pem` private keys). |
| `POST` | `/api/v1/backup/verify` | Independently verify a backup bundle manifest, byte sizes, SHA-256 digests, and absence of private keys or disallowed paths. |

## Cryptographic Keys & Activity Log

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/v1/keys` | List public key metadata only (private keys never leave the server). |
| `POST` | `/api/v1/keys/rotate` | Generate and activate a new Ed25519 signing key; prior active key becomes `retired`. |
| `POST` | `/api/v1/keys/:keyId/revoke` | Revoke a key with reason; auto-rotates if revoking the active key. |
| `GET` | `/api/v1/activity?limit=100` | Retrieve hash-chained operational activity log and chain integrity verification status. |

## Relay Requests, Risks, Audits & Local Intelligence

| Method | Path | Description |
| --- | --- | --- |
| `GET` / `POST` / `DELETE` | `/api/v1/requests` (`/:id`) | Manage owner-assigned collection requests. |
| `GET` / `POST` / `PATCH` / `DELETE` | `/api/v1/risks` (`/:id`) | Manage risk register items with inherent/residual scoring and treatment plans. |
| `GET` / `POST` | `/api/v1/audits` | List or create audit engagements. |
| `PATCH` | `/api/v1/audits/:id/status` | Transition engagement status (`planning`, `fieldwork`, `review`, `completed`). |
| `POST` | `/api/v1/audits/:id/findings` | Add a finding and corrective action to an audit engagement. |
| `PATCH` | `/api/v1/audits/:auditId/findings/:findingId` | Update finding status (`open`, `in_progress`, `remediated`, `accepted`). |
| `POST` | `/api/v1/intelligence/analyze` | Run local deterministic pre-ingestion artifact analysis (no external API calls). |
| `GET` | `/api/v1/intelligence/gaps` | List deterministic control-gap recommendations. |
