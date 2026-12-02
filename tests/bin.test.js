const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const events = require("node:events");

const { createVaultApp } = require("../src/app");
const { openVaultStore } = require("../src/config/sqliteStore");

async function startTestServer(app) {
  const server = app.listen(0, "127.0.0.1");
  await events.once(server, "listening");
  const { port } = server.address();
  return { server, baseUrl: `http://127.0.0.1:${port}` };
}

test("Zero-knowledge AES-256-GCM encryption, burn-after-reading, and SQLite durability", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zk-vault-test-"));
  const adminKey = "test-vault-admin-key-32-bytes-ok";
  const jwtSecret = "test-vault-jwt-secret-32-bytes-ok";

  const { app, store } = createVaultApp({
    dataDir: tmpDir,
    adminKey,
    jwtSecret,
    logLevel: "silent",
  });

  const { server, baseUrl } = await startTestServer(app);
  let storeClosed = false;

  try {
    // 1. Health & strict security headers
    const healthRes = await fetch(`${baseUrl}/readyz`);
    assert.equal(healthRes.status, 200);
    assert.equal(healthRes.headers.get("x-frame-options"), "DENY");
    assert.equal(healthRes.headers.get("x-content-type-options"), "nosniff");

    // 2. Client-side WebCrypto AES-256-GCM encrypt
    const subtle = crypto.webcrypto.subtle;
    const key = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const secretText = "ROLLOUT_TARGET=edge-gateway-prod-v1\nKEY_EPOCH=2026-Q4";
    const cipherBuf = await subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(secretText));

    const toB64Url = (buf) => Buffer.from(buf).toString("base64url");

    const createRes = await fetch(`${baseUrl}/api/bins`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        title: "Rotations",
        language: "bash",
        ciphertext: toB64Url(cipherBuf),
        iv: toB64Url(iv),
        burnAfterRead: true,
        ttlSeconds: 3600,
      }),
    });
    assert.equal(createRes.status, 201);
    const created = await createRes.json();
    assert.match(created.id, /^[a-f0-9]{16}$/);

    // 3. First read returns ciphertext & burns atomically
    const fetch1 = await fetch(`${baseUrl}/api/bins/${created.id}`);
    assert.equal(fetch1.status, 200);
    const blob = await fetch1.json();
    assert.equal(blob.burnedNow, true);
    const plainBuf = await subtle.decrypt(
      { name: "AES-GCM", iv: Buffer.from(blob.iv, "base64url") },
      key,
      Buffer.from(blob.ciphertext, "base64url")
    );
    assert.equal(new TextDecoder().decode(plainBuf), secretText);

    // 4. Second fetch returns 404 after burn
    const fetch2 = await fetch(`${baseUrl}/api/bins/${created.id}`);
    assert.equal(fetch2.status, 404);

    // 5. Persistent unburned bin survives store close + reopen
    const persistRes = await fetch(`${baseUrl}/api/bins`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        title: "Durable Snippet",
        ciphertext: toB64Url(cipherBuf),
        iv: toB64Url(iv),
        burnAfterRead: false,
        ttlSeconds: 3600,
      }),
    });
    assert.equal(persistRes.status, 201);
    const durable = await persistRes.json();

    // Admin audit endpoints reject unauthenticated requests
    const unauthAudit = await fetch(`${baseUrl}/api/vault/bins`);
    assert.equal(unauthAudit.status, 401);

    const authRes = await fetch(`${baseUrl}/api/auth/session`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ adminKey }),
    });
    assert.equal(authRes.status, 200);
    const { token } = await authRes.json();

    const adminList = await fetch(`${baseUrl}/api/vault/bins`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(adminList.status, 200);
    const listed = await adminList.json();
    assert.equal(listed.bins.length, 1);
    assert.equal(listed.bins[0].id, durable.id);

    store.close();
    storeClosed = true;
    const reopened = openVaultStore(tmpDir);
    assert.equal(reopened.listActiveMetadata()[0].id, durable.id);
    reopened.close();
  } finally {
    if (!storeClosed) store.close();
    server.closeAllConnections();
    server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Zod input validator rejects malformed payloads cleanly", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zk-val-test-"));
  const { app, store } = createVaultApp({ dataDir: tmpDir, logLevel: "silent" });
  const { server, baseUrl } = await startTestServer(app);

  try {
    const res = await fetch(`${baseUrl}/api/bins`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ciphertext: "bad spaces!!", iv: "short", ttlSeconds: 5 }),
    });
    assert.equal(res.status, 400);
  } finally {
    store.close();
    server.closeAllConnections();
    server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
