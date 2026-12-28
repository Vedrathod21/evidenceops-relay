# Architecture — EvidenceOps Relay

**Cloud Dynasty × Infinity Dynasty** · *Beyond Boundaries. Beyond Time.*

## Overview

EvidenceOps Relay v1.2.0 runs as a modular TypeScript monolith on **Node.js 22**, combining an Express API backend (`server.ts`), a React/Vite/Tailwind CSS v4 workbench (`src/`), and a self-contained cryptographic evidence store (`demo/store` by default, configurable via `EVIDENCE_STORE_DIR`).

```mermaid
flowchart TB
  UI[React 19 + Tailwind v4 Workbench] -->|REST /api/v1/*| API[Express API Server]
  API --> Lock[withStoreLock Async FIFO Queue]
  Lock --> Store[EvidenceStore]
  Lock --> Collectors[CollectorRegistry Plugins]
  Lock --> Life[EvidenceLifecycleManager Sidecar]
  Lock --> Relay[RelayManager]
  Lock --> Risks[RiskManager]
  Lock --> Audits[AuditManager]
  Lock --> Activity[ActivityLog Hash Chain]
  API --> Intel[Local Compliance Intelligence]
  Store --> Crypto[SHA-256 / Canonical JSON / Merkle / Ed25519]
  Store --> Keys[KeyManager Public Registry + 0600 .keys/]
  Store --> Disk[(Atomic Files: chain.json, content/, meta/)]
  Collectors --> Store
```

## Knowledge Graph (Domain Relationships)

```mermaid
flowchart LR
  Framework[SOC 2 / ISO 27001 / Cross-Refs] -->|contains| Control[Control]
  Control -->|assigned via| Request[RelayRequest]
  Request -->|fulfilled by| Collector[CollectorPlugin]
  Collector -->|creates| Evidence[Immutable EvidenceObject]
  Evidence -->|anchored in| Chain[HashChain + Merkle Root]
  Evidence -->|signed by| Key[Ed25519 Signing Key]
  Evidence -->|annotated by| Lifecycle[Lifecycle Sidecar]
  Control -->|mitigates| Risk[Risk Record]
  Audit[Audit Engagement] -->|produces| Finding[Finding & Corrective Action]
  Finding -->|links to| Control
```

## Module Boundaries (`src/evidenceops/`)

| Module | Responsibility |
| --- | --- |
| `crypto.ts` | SHA-256 hashing, deterministic canonical JSON, domain-separated binary Merkle root, append-only `HashChain`, Ed25519 `Signer`, atomic `fsync`+rename writes (`writeFileAtomic`). |
| `keys.ts` | Persistent Ed25519 `KeyManager` with key rotation, revocation, legacy imported-key registration, and public-only metadata exposure. |
| `core.ts` | `EvidenceObject`, `EvidenceChain`, and `EvidenceStore` with strict chain-to-object consistency verification, orphan/duplicate detection, Merkle root reporting, and version lineage. |
| `collectors.ts` | Legacy `FileCollector` / `MetadataCollector` plus plugin-based `CollectorRegistry` (`file_artifact`, `json_snapshot`, `csv_export`, `config_snapshot`, `system_log`) with persistent execution logs and post-ingestion integrity verification. |
| `lifecycle.ts` | Non-destructive `EvidenceLifecycleManager` sidecar (`evidence_lifecycle.json`) storing categories, tags, owners, expiration, retention policies, approval status, review history, and archival flags. |
| `controls.ts` | Versioned `ControlRegistry` (`2026.1`) with 12 SOC 2 / ISO 27001 controls and informational cross-mappings to NIST CSF, CIS Controls, GDPR, HIPAA, and PCI DSS. |
| `relay.ts` | Control ownership/cadence governance, freshness classification (`current` / `aging` / `missing`), collection `RelayRequest` lifecycle, and offline `verifySerializedPackage()`. |
| `risk.ts` | `RiskManager` for enterprise risk register, likelihood × impact (1–25) scoring, residual risk, treatment plans, and control linkage. |
| `audit.ts` | `AuditManager` for audit engagements, scope, periods, findings, and corrective actions. |
| `activity.ts` | Hash-chained, tamper-evident `ActivityLog` recording mutations, verifications, key rotations, revocations, lifecycle updates, and exports. |
| `intelligence.ts` | Local deterministic compliance engine (zero external API calls) for duplicate SHA-256 checks, quality warnings, control mapping suggestions, and gap recommendations. |
| `verify.ts` | Standalone `verifyChain` and `verifyEvidence` helpers. |

## Storage Layout

```
<EVIDENCE_STORE_DIR>/
├── chain.json               # Append-only hash chain + signed evidence metadata (v1.0 Python-compatible)
├── content/<evidence_id>    # Raw immutable evidence bytes
├── meta/<evidence_id>.json  # Individual signed evidence manifest
├── evidence_lifecycle.json  # Non-destructive lifecycle overlay (tags, expiry, review history)
├── collector_runs.json      # Collector plugin execution logs & integrity checks
├── key_registry.json        # Public key metadata, status, rotation & revocation log
├── .keys/<key_id>.pem       # Server-only local PKCS#8 Ed25519 private key (mode 0600, never exported)
├── activity_log.json        # Hash-chained operational & security audit log
├── relay_state.json         # Control ownership, review cadence & collection requests
├── risk_register.json       # Risk register items and treatment tracking
└── audit_engagements.json   # Audit engagements, findings & corrective actions
```

## Concurrency & Crash Safety

- All mutations run through an async FIFO queue (`withStoreLock`) in `server.ts`.
- All JSON and evidence writes use `writeFileAtomic` (write temp file → `fsync` → atomic `rename`).
- Lifecycle metadata is strictly decoupled from signed objects to preserve historical signatures and hash-chain commitments.
