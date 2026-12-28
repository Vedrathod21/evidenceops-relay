<!--
  EvidenceOps Relay — README.md
  Built on the Cloud Dynasty × Universal README Design Architecture.
-->

<!-- ========================= HERO / BRANDING ========================= -->
<div align="center">

<img src="./public/banner.svg" alt="EvidenceOps Relay — Cloud Dynasty banner" width="100%" />

<h1>⚡ EvidenceOps Relay</h1>

<p>
  <strong>Immutable, auditor-grade evidence collection, lifecycle governance, and independent cryptographic verification for SOC 2 and ISO/IEC 27001.</strong>
</p>

<p>
  <a href="./API.md">📚 API Reference</a> ·
  <a href="./MASTER_REPORT.md">🧭 Master Report</a> ·
  <a href="./DEPLOYMENT.md">▲ Vercel Deploy Guide</a> ·
  <a href="./ARCHITECTURE.md">🏗️ Architecture</a> ·
  <a href="https://github.com/Vedrathod21/evidenceops-relay/issues">🐛 Report an Issue</a>
</p>

<p>
  <img src="https://img.shields.io/github/stars/Vedrathod21/evidenceops-relay?style=for-the-badge&logo=github&color=C8A96B&label=STARS" alt="GitHub stars" />
  <img src="https://img.shields.io/github/forks/Vedrathod21/evidenceops-relay?style=for-the-badge&logo=github&color=315D91&label=FORKS" alt="GitHub forks" />
  <img src="https://img.shields.io/github/issues/Vedrathod21/evidenceops-relay?style=for-the-badge&logo=github&color=6550A0&label=ISSUES" alt="Open issues" />
</p>

<p>
  <img src="https://img.shields.io/badge/status-active-315D91?style=flat-square" alt="Project status: active" />
  <img src="https://img.shields.io/badge/version-1.6.0-C8A96B?style=flat-square" alt="Project version: 1.6.0" />
  <img src="https://img.shields.io/badge/platform-Node.js%2022%20%7C%20Web%20%7C%20CLI-080F1D?style=flat-square" alt="Supported platforms" />
</p>

<p>
  Replace screenshot chasing with signed, hash-chained, independently verifiable raw evidence artifacts — styled in the <strong>Cloud Dynasty</strong> design architecture (<em>Beyond Boundaries. Beyond Time.</em>).
</p>

</div>

---

## 🧭 Navigation

- [Introduction](#-introduction--who-i-am)
- [What You Build](#-what-you-build)
- [Project Overview](#-what-is-this-project)
- [Problem Statement](#-problem-statement)
- [Features](#-features)
- [Tech Stack](#%EF%B8%8F-tech-stack)
- [Installation](#-installation)
- [How to Use](#-how-to-use)
- [Project Architecture](#%EF%B8%8F-project-architecture)
- [Experiments & Benchmarks](#-engineering-experiments--benchmarks)
- [Why Use This Project?](#-why-use-this-project)
- [Roadmap](#%EF%B8%8F-roadmap)
- [FAQ](#-frequently-asked-questions-faq)
- [Contributing](#-contributing)
- [Issues & Feedback](#-issues-and-feedback)
- [License](#-license)
- [Support](#-support)
- [Author & Credits](#-author--credits)

---

## 🧑‍🔬 Introduction — Who I Am

Hello! I'm **Rathod Ved Manishkumar**, an independent technology enthusiast passionate about innovation, programming, artificial intelligence, and building useful digital solutions. I enjoy exploring emerging technologies, learning new concepts, experimenting with ideas, and developing projects that solve real-world problems.

My mission is to explore the possibilities of technology and contribute to the open-source community by building meaningful, practical, and innovative projects.

### Areas of Interest

- Artificial Intelligence (AI), Generative AI, and Large Language Models (LLMs)
- Agentic AI, AI agents, and intelligent systems
- Software development, automation, and productivity
- Open-source technology and developer tools
- Research, innovation, and emerging technologies
- Human emotional systems

### What I Do

- Explore modern technologies and AI innovations.
- Build and experiment with software projects.
- Research AI-powered tools and applications.
- Explore automation and intelligent systems.
- Learn through practical implementation.
- Share knowledge and contribute to open-source projects.

### My Technology Perspective

I am particularly interested in understanding how AI, intelligent agents, automation, and modern software technologies can work together to create useful solutions.

### Open-Source Vision

I believe open-source technology makes innovation accessible to everyone. My vision is to build, improve, and share projects that developers, learners, and technology enthusiasts can explore and benefit from.

### Collaboration

I welcome opportunities to connect with developers, researchers, innovators, and open-source enthusiasts. I am always interested in learning, exchanging ideas, and exploring meaningful collaborations.

### Personal Philosophy

Keep learning. Think creatively. Build practically. Experiment continuously. Share knowledge. Innovate responsibly. Quality over quantity. Faith over time. Trust beyond time. Beyond boundaries. Beyond time.

> *Exploring Technology. Building Ideas. Creating Possibilities.*

---

## 🎁 What You Build

- **Core domain:** Compliance automation, cryptographic audit trails, and security operations tooling.
- **Primary capability:** Collects raw evidence artifacts, hashes them with streaming SHA-256, chains them with domain-separated Merkle roots and Ed25519 digital signatures, maps them to SOC 2 / ISO 27001 controls, and exports independently verifiable packages and backups.
- **Target audience:** Security engineers, GRC/compliance teams, engineering leads, and external auditors preparing for SOC 2 and ISO/IEC 27001 audits.
- **Main outcome:** Auditor-ready, tamper-evident proof packages and continuous control coverage visibility without fragile screenshots or spreadsheet chasing.
- **Project type:** Full-stack web workbench (React 19 + Express), versioned REST API (`/api/v1/*`), and standalone Node.js 22 CLI (`src/cli.ts`).

---

## 🚀 What Is This Project?

**EvidenceOps Relay** is a cryptographic compliance and evidence management platform migrated from the original Python v1.0.0 CLI (`Vedrathod21/evidenceops-relay`) to **Node.js 22 + Express + React 19 / Vite / Tailwind CSS v4**. It preserves byte-for-byte cryptographic compatibility with the original `demo/store/chain.json` format while adding enterprise workflows, plugin collectors, non-destructive lifecycle tracking, risk & audit management, compliance alerts, safe backups/restores, and single-artifact Merkle inclusion proofs.

### At a Glance

| Item | Details |
| --- | --- |
| Project | EvidenceOps Relay |
| Category | Compliance Automation & Cryptographic Audit Trails |
| Main purpose | Immutable evidence collection, control mapping, and offline verification |
| Audience | Security teams, compliance managers, and external auditors |
| Current version | `1.6.0` |
| Status | Active (single-instance preview runtime) |
| License | Not specified yet (no `LICENSE` file in repository) |
| Documentation | [`MASTER_REPORT.md`](./MASTER_REPORT.md) · [`API.md`](./API.md) · [`ARCHITECTURE.md`](./ARCHITECTURE.md) |

---

## 🎯 Problem Statement

Compliance and audit teams repeatedly run into the same operational problems:

- **Manual screenshot chasing:** Point-in-time screenshots and ad-hoc spreadsheet exports are slow to gather and hard to verify independently.
- **Version and ownership confusion:** Evidence gets overwritten, duplicated, or disconnected from the control owner and review cadence.
- **Tamper and trust gaps:** Plain files stored in shared folders provide no cryptographic proof of integrity or inclusion in an append-only audit log.
- **All-or-nothing auditor sharing:** Verifying a single artifact often requires handing over an entire evidence archive.

### Our Approach

EvidenceOps Relay stores raw evidence bytes untouched alongside canonical JSON metadata hashed with streaming SHA-256, linked into an append-only hash chain, committed to a domain-separated binary Merkle tree, and signed with persistent Ed25519 keys. Metadata edits (tags, owners, expiration, approval status) live in a separate lifecycle overlay so signed evidence is never mutated. External auditors can verify whole stores, exported audit packages, backup manifests, or a single artifact via an O(log n) Merkle inclusion proof.

---

## ✨ Features

| Feature | Description |
| --- | --- |
| ⚡ Immutable Evidence Ledger | Canonical JSON payload hashing, chunked 64 KiB streaming `sha256File()`, append-only hash chain, and Ed25519 signatures with version lineage and duplicate SHA-256 detection. |
| 🌳 Merkle Root & Inclusion Proofs | Domain-separated binary SHA-256 Merkle root with one-click per-artifact `merkle_proof_*.json` export and automatic verification inside the **Verifier** view, API, and CLI. |
| 🔌 Plugin Collector Framework | Extensible `CollectorRegistry` with 5 built-in plugins (`file_artifact`, `json_snapshot`, `csv_export`, `config_snapshot`, `system_log`), persistent run logs, and post-ingestion SHA-256 verification. |
| 🛡️ Non-Destructive Lifecycle Overlay | Categories, tags, owners, expiration dates, retention policies, approval statuses, review history, and archival stored separately in `evidence_lifecycle.json`. |
| 💾 Public-Safe Backup & Safe Restore | Allowlisted backup bundles (`evidenceops-backup-v1`) with base64 binaries and SHA-256 manifests — strictly excluding `.keys/*.pem` private signing keys — plus non-destructive `restore-backup`. |
| 📋 Multi-Framework Control Matrix | Versioned catalog (`2026.1`) covering SOC 2 and ISO/IEC 27001 with review cadence freshness and informational cross-mappings (`NIST_CSF`, `CIS`, `GDPR`, `HIPAA`, `PCI_DSS`). |
| 🧠 Local Compliance Intelligence | Deterministic server-side pre-ingestion analysis (duplicate detection, screenshot warnings, JSON checks, keyword control suggestions, gap recommendations) with **zero external AI API calls**. |
| 🚨 Alerts, Risks, Audits & Reports | On-demand compliance alerts with persistent acknowledgments, 1–5 inherent/residual risk register, audit engagements/findings tracker, and HTML-escaped printable executive report. |
| 🎨 Cloud Dynasty Dual-Theme UI | Celestial Sovereignty dark theme (`#030509` / `#080F1D` / `#C8A96B` / `#315D91`) and **Light Realm** (`#F4F3EF`) contrast switch with `Cormorant Garamond`, `Manrope`, and `IBM Plex Mono`. |

---

## 🛠️ Tech Stack

Only technologies actually present in `package.json` and the source tree are listed below.

| Layer | Technology | Purpose |
| --- | --- | --- |
| Language | TypeScript (Node.js 22 native type-stripping) | Strict typing across backend, domain modules, CLI, and React frontend. |
| Backend / API | Express `^4.21.2` | Versioned REST API (`/api/v1/*` and `/api/*`), security headers, rate limiting, and mutation locking. |
| Frontend | React `^19.0.0`, Vite `^6.2.0` | Interactive compliance workbench with 10 specialized views. |
| Styling | Tailwind CSS `^4.1.0` (`@tailwindcss/vite`) | Cloud Dynasty design tokens, `@custom-variant dark` dual-theme support, responsive layouts. |
| Cryptography | Node.js built-in `node:crypto` | SHA-256 streaming hashing, Ed25519 signing/verification, domain-separated Merkle trees & proofs. |
| Storage | Local JSON + raw binary files (`EVIDENCE_STORE_DIR`, or ephemeral `/tmp` on Vercel) | Atomic `fsync` + rename persistence; private keys isolated under `.keys/` (`0600`). |
| Deployment | Node.js `22.x` server (`server.ts`) & Vercel serverless (`api/index.mjs`, `vercel.json`) | Express app extracted into `src/serverApp.ts` for both local and serverless runtimes. |
| Testing | Node.js built-in `node:test` + `node:assert/strict` | Unit (`tests/core.test.ts`) and live HTTP end-to-end (`tests/e2e.test.ts`) test suites. |

<p align="left">
  <img src="https://skillicons.dev/icons?i=ts,nodejs,express,react,vite,tailwind&theme=dark" alt="Technologies used in this project: TypeScript, Node.js, Express, React, Vite, Tailwind CSS" />
</p>

> Verification note: The icons above are a visual summary, not proof of implementation. Confirm each technology against `package.json` and `src/`.

---

## 📥 Installation

### Prerequisites

- **Node.js 22+** (required for native `.ts` execution of `server.ts`, `src/cli.ts`, and `npm test`)
- **npm** (ships with Node.js)

### Clone & Install

```bash
git clone https://github.com/Vedrathod21/evidenceops-relay.git
cd evidenceops-relay
npm install
```

### Configure Environment

```bash
cp .env.example .env
```

Available variables in `.env.example`:

```env
PORT=3000
EVIDENCE_STORE_DIR=./demo/store
EVIDENCEOPS_SIGNING_KEY_PEM=
```

Never commit secrets, access tokens, passwords, or private signing keys.

---

## 🚀 How to Use

### Start the Web Workbench

```bash
# Development (Express + Vite middleware on port 3000)
npm run dev

# Production build & start
npm run build
NODE_ENV=production npm start
```

Open `http://localhost:3000`.

### Run Tests & Type Check

```bash
npm test          # Unit, crypto, backup/restore & tamper-detection tests
npm run test:e2e  # Full HTTP end-to-end & Vercel cold-start /tmp suite
npm run lint      # TypeScript strict check (tsc --noEmit)
```

### Deploy to Vercel (Preview / Demo)

The repository includes `vercel.json`, `api/index.mjs`, `src/serverApp.ts`, and `.gitignore` (excluding `**/.keys/` and `*.pem`). See [`DEPLOYMENT.md`](./DEPLOYMENT.md) for setup steps and important serverless limits (ephemeral `/tmp` storage, ~4.5 MB request body cap, and optional `EVIDENCEOPS_SIGNING_KEY_PEM`).

### Standalone CLI (`src/cli.ts`)

```bash
node src/cli.ts --store ./demo/store verify
node src/cli.ts --store ./demo/store list
node src/cli.ts --store ./demo/store controls
node src/cli.ts --store ./demo/store alerts
node src/cli.ts --store ./demo/store export --out ./audit_package
node src/cli.ts --store ./demo/store backup --out ./evidenceops_backup.json
node src/cli.ts verify-backup ./evidenceops_backup.json
node src/cli.ts restore-backup ./evidenceops_backup.json --out ./restored_store
node src/cli.ts --store ./demo/store proof 8357c19d-7007-48e4-9642-1e739ecea00d
```

### API Usage Highlights

All routes are served under `/api/v1/*` (and aliased at `/api/*`). Full reference: [`API.md`](./API.md).

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/v1/health` | Service status, version (`1.6.0`), evidence count, and collector count. |
| `GET` | `/api/v1/verify` | Full store verification (chain, binding, Ed25519 signatures, SHA-256 content). |
| `GET` | `/api/v1/verify/:id/proof` | Generate an O(log n) Merkle inclusion proof for one artifact. |
| `POST` | `/api/v1/verify/proof` | Independently verify a Merkle inclusion proof. |
| `GET` | `/api/v1/backup` | Export public-safe full store backup (excludes `.keys/*.pem`). |
| `POST` | `/api/v1/backup/verify` | Independently verify a backup bundle manifest and SHA-256 digests. |
| `GET` | `/api/v1/reports/executive` | Download HTML-escaped printable executive compliance report. |

```bash
curl -s http://localhost:3000/api/v1/health
```

---

## 🏗️ Project Architecture

EvidenceOps Relay follows a modular monolith architecture separating cryptographic primitives, immutable store persistence, workflow overlays, API routing, CLI tooling, and the React UI.

| Layer | Responsibility | Actual Modules |
| --- | --- | --- |
| Input Layer | Receives and validates user actions, uploads, and CLI flags. | `src/App.tsx`, `src/components/*`, `server.ts`, `src/cli.ts` |
| Processing Layer | Normalizes JSON snapshots, validates CSV/config inputs, streams SHA-256 chunks, checks path confinement. | `collectors.ts`, `crypto.ts`, `intelligence.ts` |
| Logic Layer | Hash chaining, Ed25519 key lifecycle, Merkle proofs, control mapping, alerts, risks, audits, backups. | `core.ts`, `keys.ts`, `controls.ts`, `lifecycle.ts`, `relay.ts`, `risk.ts`, `audit.ts`, `alerts.ts`, `backup.ts`, `activity.ts` |
| Output Layer | Immutable store files, API JSON responses, printable HTML reports, audit & backup bundles. | `report.ts`, `verify.ts`, `demo/store/*` |

### System Workflow

```mermaid
flowchart TD
    A["Input Layer (Web UI / REST API v1 / CLI)"] --> B["Processing Layer (Collectors / Validation / Streaming SHA-256)"]
    B --> C["Domain Logic (Hash Chain / Ed25519 / Merkle Tree / Controls / Alerts)"]
    C --> D["Output Layer (Immutable Store / Backup Bundles / Printable Report)"]
    D -. "Independent verification & audit feedback" .-> A

    style A fill:#080F1D,stroke:#C8A96B,color:#F4F3EF
    style B fill:#101827,stroke:#315D91,color:#F4F3EF
    style C fill:#080F1D,stroke:#6550A0,color:#F4F3EF
    style D fill:#101827,stroke:#AAB7C8,color:#F4F3EF
```

### Repository Structure

```text
evidenceops-relay/
├── api/
│   └── index.mjs
├── demo/
│   ├── audit_package/
│   ├── sample_evidence/
│   └── store/
├── public/
│   └── banner.svg
├── src/
│   ├── components/
│   │   ├── AlertsView.tsx
│   │   ├── AuditsView.tsx
│   │   ├── CloudDynastyMark.tsx
│   │   ├── CollectModal.tsx
│   │   ├── CollectorsView.tsx
│   │   ├── ControlMatrixView.tsx
│   │   ├── EvidenceLifecyclePanel.tsx
│   │   ├── KeysSecurityView.tsx
│   │   ├── RelayRequestsView.tsx
│   │   ├── RiskRegisterView.tsx
│   │   └── VerifierView.tsx
│   ├── evidenceops/
│   │   ├── activity.ts
│   │   ├── alerts.ts
│   │   ├── audit.ts
│   │   ├── backup.ts
│   │   ├── collectors.ts
│   │   ├── controls.ts
│   │   ├── core.ts
│   │   ├── crypto.ts
│   │   ├── index.ts
│   │   ├── intelligence.ts
│   │   ├── keys.ts
│   │   ├── lifecycle.ts
│   │   ├── relay.ts
│   │   ├── report.ts
│   │   ├── risk.ts
│   │   └── verify.ts
│   ├── App.tsx
│   ├── cli.ts
│   ├── index.css
│   ├── main.tsx
│   ├── serverApp.ts
│   ├── types.ts
│   └── utils.ts
├── tests/
│   ├── core.test.ts
│   └── e2e.test.ts
├── .env.example
├── .gitignore
├── index.html
├── metadata.json
├── package.json
├── server.ts
├── tsconfig.json
├── vercel.json
├── vite.config.ts
├── API.md
├── ARCHITECTURE.md
├── CHANGELOG.md
├── CONFIGURATION.md
├── CONTRIBUTING.md
├── DEPLOYMENT.md
├── DEVELOPMENT.md
├── INSTALLATION.md
├── MASTER_REPORT.md
├── README.md
├── ROADMAP.md
└── SECURITY.md
```

---

## 📊 Engineering Experiments & Benchmarks

Only measured outputs from commands actually executed in this repository are recorded below.

| Verification Check | Environment | Metric | Measured Result |
| --- | --- | --- | --- |
| `npm test` (`tests/core.test.ts`) | Node.js 22, local workspace | Automated unit test pass count & runtime | 16 / 16 passed (`870.79 ms`) |
| `npm run test:e2e` (`tests/e2e.test.ts`) | Node.js 22, ephemeral HTTP server | Full API, crypto, backup, security & `VERCEL=1` `/tmp` copy suite | 2 / 2 suites passed (`1176.51 ms`) |
| `demo/store` full verification | Node.js 22 CLI (`verify`) | Chain, binding, signatures, content, Merkle root | `overall: true`, `count: 3`, Merkle `e94dc98c…926af` |
| Backup & safe restore round-trip | Node.js 22 CLI (`backup` → `restore-backup` → `verify`) | Files restored & private key check | 12 files (`18,565` bytes), `no_private_keys: true`, root matched |
| Single-item Merkle proof | Live API (`GET /api/v1/verify/:id/proof` → `POST /api/v1/verify/proof`) | Proof validation result | `valid: true`, root matched |
| `npm run lint` (`tsc --noEmit`) | TypeScript `^5.7.3` | Static type check (`src`, `api`, `server.ts`, `tests`, `vite.config.ts`) | Exit code `0` (no errors) |

> Reproducibility: Run `npm test`, `npm run lint`, and the CLI commands in [How to Use](#-how-to-use). No synthetic throughput or load-testing benchmarks are claimed.

---

## 💡 Why Use This Project?

- **Practical value:** Replaces screenshot chasing with signed, hash-chained raw evidence tied directly to SOC 2 and ISO/IEC 27001 controls.
- **Zero-trust verification:** Auditors can verify a single item's Merkle proof, a backup manifest, or the full chain without touching production systems.
- **Privacy by design:** Local compliance intelligence makes zero external AI API calls; private Ed25519 keys never leave the server or enter exports/backups.
- **Transparent boundaries:** Flat-file storage, missing auth/RBAC, and unimplemented external integrations are explicitly documented in [`SECURITY.md`](./SECURITY.md) and [`MASTER_REPORT.md`](./MASTER_REPORT.md).

---

## 🗺️ Roadmap

- [x] Byte-for-byte compatible Node.js 22 migration of original Python `demo/store` hash chain & Ed25519 signatures
- [x] Persistent Ed25519 key rotation/revocation, atomic writes, Merkle root, and tamper-evident activity log
- [x] Plugin collector framework (`CollectorRegistry`) and non-destructive lifecycle overlay
- [x] Compliance alerts engine, risk register, audit engagements/findings, and HTML-escaped printable executive report
- [x] Streaming 64 KiB `sha256File()`, public-safe backup bundles, safe non-destructive restore, and O(log n) Merkle inclusion proofs
- [x] In-app Merkle proof export/verification and Cloud Dynasty dual-theme branding (`Celestial Sovereignty` / `Light Realm`)
- [x] Vercel serverless deployment packaging (`api/index.ts`, `src/serverApp.ts`, `vercel.json`, `.gitignore`) and HTTP end-to-end test suite (`tests/e2e.test.ts`)
- [ ] User authentication, SSO, and RBAC (admin, compliance manager, contributor, read-only auditor)
- [ ] PostgreSQL metadata store with versioned migrations and immutable object storage (S3 Object Lock / GCS WORM)
- [ ] External RFC 3161 trusted timestamping authority integration
- [ ] Automated third-party cloud/ticketing connectors and webhook alert delivery with durable retries
- [ ] Native server-side PDF/DOCX export workers

> Roadmap items reflect planned directions rather than delivery commitments.

---

## ❓ Frequently Asked Questions (FAQ)

**What is EvidenceOps Relay?**  
An open-architecture compliance and evidence platform that hashes, chains, signs, organizes, and independently verifies raw SOC 2 and ISO/IEC 27001 audit evidence.

**Is this project free?**  
No `LICENSE` file is currently included in the repository; confirm reuse permissions with the repository owner before commercial redistribution.

**How do I run it locally?**  
Install Node.js 22+, run `npm install`, copy `.env.example` to `.env`, and run `npm run dev`.

**Does it send evidence to external AI services?**  
No. All pre-ingestion checks and gap recommendations are deterministic and execute locally with zero external API calls.

**Are APIs and CLI tools included?**  
Yes. Both the versioned REST API (`/api/v1/*`, documented in [`API.md`](./API.md)) and the standalone CLI (`src/cli.ts`) are implemented.

**Is it ready for multi-tenant public SaaS deployment?**  
Not yet. Place it behind authenticating infrastructure and review [`SECURITY.md`](./SECURITY.md) — user authentication, RBAC, multi-tenancy, and PostgreSQL/object-lock storage are planned roadmap milestones.

---

## 🤝 Contributing

Contributions, suggestions, documentation improvements, and bug reports are welcome:

1. Read [`CONTRIBUTING.md`](./CONTRIBUTING.md).
2. Check existing issues before starting work.
3. Fork the repository and create a focused branch.
4. Add or update tests in `tests/core.test.ts` and `tests/e2e.test.ts`.
5. Run `npm test`, `npm run test:e2e`, `npm run lint`, and `npm run build`.
6. Open a pull request with a clear explanation.

---

## 🐛 Issues and Feedback

Found a bug or have a feature request?

- Search existing issues on [GitHub Issues](https://github.com/Vedrathod21/evidenceops-relay/issues) first.
- Include steps to reproduce, expected vs. actual behavior, Node.js version, and sanitized logs.
- Never post secrets, personal data, or private keys in public issues.
- Review [`SECURITY.md`](./SECURITY.md) for security notes and threat boundaries.

---

## 📄 License

No `LICENSE` file is currently present in this repository. Do not assume open-source reuse permissions until the owner adds a formal license file.

---

## ⭐ Support

If this project is useful:

- ⭐ Star the repository
- 🍴 Fork it and experiment
- 🐛 Report reproducible issues
- 💡 Suggest improvements
- 📣 Share it with developers and compliance engineers

<div align="center">

**BUILD · EXPERIMENT · ITERATE · SHARE**

<sub>EvidenceOps Relay — Cloud Dynasty · Beyond Boundaries. Beyond Time.</sub>

<p>
  <a href="#-evidenceops-relay">⬆ Back to top</a>
</p>

</div>

---

## 👤 Author & Credits

**Rathod Ved Manishkumar**  
Independent technology enthusiast exploring AI, software development, automation, and open-source innovation.

- **GitHub:** https://github.com/Vedrathod21
- **LinkedIn:** https://www.linkedin.com/in/ved-rathod-583b6b37a/
- **Email:** vedrathod2003@gmail.com
- **Blog:** https://vedrathod2003.blogspot.com
- **Instagram:** https://www.instagram.com/vx_dyncarch_21/

### Acknowledgements

Built using Node.js, Express, React, Vite, Tailwind CSS, TypeScript, and the original `Vedrathod21/evidenceops-relay` Python v1.0.0 cryptographic design.
