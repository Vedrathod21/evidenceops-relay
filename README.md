# EvidenceOps Relay

**Cloud Dynasty × Infinity Dynasty**

> Beyond Boundaries. Beyond Time.

Immutable, auditor-grade evidence collection and verification for SOC 2 and ISO 27001.

## Why

Traditional audit evidence collection is still dominated by screenshots, spreadsheets and last-minute chasing of control owners. That process is slow, error-prone and produces evidence that is difficult for an auditor to independently verify.

EvidenceOps Relay replaces point-in-time collection with:

- Cryptographically hashed evidence objects
- Append-only hash-chained audit trail
- Optional Ed25519 attestation signatures
- Control mapping to SOC 2 & ISO 27001
- Self-contained export packages that any auditor can re-verify offline

## Quick Start

```bash
pip install -e .
evidenceops --store ./my_store init
evidenceops --store ./my_store ingest policy.pdf --controls A.5.1,CC6.1 --type policy --title "IS Policy v2"
evidenceops --store ./my_store verify
evidenceops --store ./my_store export --out ./auditor_package
```

## Design Principles (Cloud Dynasty)

- **Eternal** — evidence integrity does not depend on temporary tooling
- **Celestial** — clear, deep, structured information architecture
- **Sovereign** — cryptographic ownership and independent verification
- **Intelligent** — minimal, precise, automation-ready

## Architecture Snapshot

```
EvidenceObject
  ├── content_hash (SHA-256 of binary)
  ├── payload_hash (canonical metadata)
  ├── chain_hash   (linked to previous tip)
  └── signature    (Ed25519 over chain tip + payload)

EvidenceChain  → append-only HashChain
EvidenceStore  → content/ + meta/ + chain.json
```

## Tests

```bash
pytest -q
```

All tests must pass before any release.

## Brand

Cloud Dynasty — Built on Vision. United by Purpose. Defined by Infinity.
