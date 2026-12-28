# Configuration Guide

Configure EvidenceOps Relay via environment variables (see `.env.example`):

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `3000` | HTTP port bound on `0.0.0.0`. |
| `EVIDENCE_STORE_DIR` | `./demo/store` | Directory path holding chain data, raw evidence objects, lifecycle overlay, and registry files. |
| `EVIDENCEOPS_SIGNING_KEY_PEM` | *(unset)* | Optional PKCS#8 Ed25519 private key PEM supplied from a secret manager/KMS. When unset, a persistent local `0600` key is generated under `<EVIDENCE_STORE_DIR>/.keys/`. |
| `NODE_ENV` | `development` | Set to `production` to serve built assets from `dist/`. |

## Security Rules

- Never commit `.env` files or private PEM keys to version control.
- Never expose `EVIDENCEOPS_SIGNING_KEY_PEM` with a `VITE_` prefix.
- Back up `<EVIDENCE_STORE_DIR>` regularly; losing a local `.keys/*.pem` file prevents signing with that key ID (historical verification remains possible using exported public keys in `key_registry.json` and `chain.json`).
