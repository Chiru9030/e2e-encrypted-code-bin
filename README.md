# E2E Encrypted Code Bin (`v1.0.0`)

![Node.js](https://img.shields.io/badge/Node.js-22%2B%20SQLite%20WAL-339933?style=for-the-badge&logo=nodedotjs&logoColor=white)
![WebCrypto](https://img.shields.io/badge/WebCrypto-AES--256--GCM-22D3EE?style=for-the-badge)
![PBKDF2](https://img.shields.io/badge/KDF-PBKDF2--SHA256%20310k-10B981?style=for-the-badge)
![Helmet](https://img.shields.io/badge/CSP-Strict%20Helmet%20v8-6366F1?style=for-the-badge)
![Docker](https://img.shields.io/badge/Docker-Non--Root%20Read--Only-2496ED?style=for-the-badge&logo=docker&logoColor=white)

A zero-knowledge encrypted pastebin and secret-sharing vault backed by **Node 22 native SQLite WAL**, **WebCrypto AES-256-GCM**, **PBKDF2-SHA256 passphrase wrapping**, **atomic burn-after-reading**, and an authenticated operator audit console.

## Live Demo & Screenshots

![Zero-Knowledge Vault Screenshot](docs/screenshot.png)

<details>
<summary>Watch Live Local AES-256-GCM Encryption, Burn-After-Read & Audit Walkthrough (GIF)</summary>

![Zero-Knowledge Vault Demo](docs/demo.gif)

</details>

## Architecture

```mermaid
flowchart LR
  Browser["Browser WebCrypto UI (AES-256-GCM + PBKDF2)"] -->|POST /api/bins (Ciphertext + IV Only)| API["Express 5 + Helmet CSP + Rate Limiter"]
  Browser -.->|#key Fragment Stays Client-Side| Link["Zero-Knowledge Share URL"]
  API --> ZOD["Zod Payload Validator"]
  ZOD --> DB[("Node 22 SQLite WAL (bins + vault_audit_log)")]
  OP["Vault Operator"] -->|scrypt + HS256 JWT| API
  API -->|Metadata Only| DB
```

## Security Properties

- **Strict Zero-Knowledge**: Plaintext and random 256-bit keys / passphrases never leave the browser. Only base64url ciphertext blobs, 12-byte IVs, and 16-byte KDF salts touch SQLite.
- **Atomic Burn-After-Reading & TTL Purge**: Read counters increment inside SQLite transactions; single-read snippets purge immediately upon fetch (`404` on replay).
- **Hardened Transport & DOM**: Zero `innerHTML`, zero inline JS/CSS, Helmet v8 `X-Frame-Options: DENY` + strict CSP `'self'`, sliding per-IP rate limiter, Pino JSON telemetry.
- **Operator Governance RBAC**: Inspecting stored ciphertext metadata sizes or revoking snippets requires constant-time `scryptSync` + HS256 JWT authentication.

## Quick Start

### 1. Local Development (Node 22+)

```bash
cp .env.example .env
npm install
npm test
npm start
```

### 2. Docker (`--read-only` Non-Root)

```bash
docker compose up --build -d
```

Or build & run cleanly:

```bash
docker build -t e2e-encrypted-code-bin:v1.0.0 .
docker run -d --name e2e-code-bin \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --tmpfs /app/data:rw,uid=1000,gid=1000 \
  -p 3000:3000 \
  -e VAULT_ADMIN_KEY="replace-with-32-char-vault-admin-key" \
  e2e-encrypted-code-bin:v1.0.0
```

### 3. Kubernetes, Render & Ubuntu VM

```bash
kubectl apply -f k8s/
sudo bash deploy/vm/bootstrap.sh
```

Render blueprint included in [`render.yaml`](render.yaml).
