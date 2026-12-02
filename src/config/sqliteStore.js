const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { DatabaseSync } = require("node:sqlite");

function openVaultStore(dataDir) {
  fs.mkdirSync(dataDir, { recursive: true });
  const dbPath = path.join(dataDir, "vault.db");
  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;

    CREATE TABLE IF NOT EXISTS bins (
      id TEXT PRIMARY KEY,
      title TEXT NOT NULL DEFAULT 'Encrypted Snippet',
      language TEXT NOT NULL DEFAULT 'plaintext',
      ciphertext TEXT NOT NULL,
      iv TEXT NOT NULL,
      salt TEXT NOT NULL DEFAULT '',
      kdf_mode TEXT NOT NULL DEFAULT 'fragment-key',
      burn_after_read INTEGER NOT NULL DEFAULT 0,
      max_reads INTEGER NOT NULL DEFAULT 0,
      read_count INTEGER NOT NULL DEFAULT 0,
      expires_at INTEGER NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_bins_expires_at ON bins(expires_at);

    CREATE TABLE IF NOT EXISTS vault_audit_log (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      action TEXT NOT NULL,
      bin_id TEXT NOT NULL DEFAULT '',
      actor TEXT NOT NULL DEFAULT 'client',
      detail TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL
    );
  `);

  function purgeExpired() {
    const nowSec = Math.floor(Date.now() / 1000);
    db.prepare("DELETE FROM bins WHERE expires_at > 0 AND expires_at <= ?").run(nowSec);
  }

  function createBin(entry) {
    purgeExpired();
    const id = crypto.randomBytes(8).toString("hex");
    const createdAt = new Date().toISOString();
    const nowSec = Math.floor(Date.now() / 1000);
    const expiresAt = nowSec + entry.ttlSeconds;

    db.prepare(`
      INSERT INTO bins (
        id, title, language, ciphertext, iv, salt, kdf_mode,
        burn_after_read, max_reads, read_count, expires_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
    `).run(
      id,
      entry.title,
      entry.language,
      entry.ciphertext,
      entry.iv,
      entry.salt || "",
      entry.kdfMode,
      entry.burnAfterRead ? 1 : 0,
      entry.maxReads,
      expiresAt,
      createdAt
    );

    recordAudit("BIN_CREATED", id, "zero-knowledge-client", `kdf=${entry.kdfMode} burn=${Boolean(entry.burnAfterRead)}`);
    return {
      id,
      title: entry.title,
      language: entry.language,
      kdfMode: entry.kdfMode,
      burnAfterRead: Boolean(entry.burnAfterRead),
      maxReads: entry.maxReads,
      expiresAt,
      createdAt,
    };
  }

  function fetchAndConsumeBin(id) {
    purgeExpired();
    const row = db.prepare(`
      SELECT id, title, language, ciphertext, iv, salt, kdf_mode,
             burn_after_read, max_reads, read_count, expires_at, created_at
      FROM bins WHERE id = ?
    `).get(id);

    if (!row) {
      return null;
    }

    const nextCount = row.read_count + 1;
    const shouldBurn = row.burn_after_read === 1 || (row.max_reads > 0 && nextCount >= row.max_reads);

    if (shouldBurn) {
      db.prepare("DELETE FROM bins WHERE id = ?").run(id);
      recordAudit("BIN_BURNED", id, "zero-knowledge-client", `reads=${nextCount}`);
    } else {
      db.prepare("UPDATE bins SET read_count = ? WHERE id = ?").run(nextCount, id);
      recordAudit("BIN_READ", id, "zero-knowledge-client", `reads=${nextCount}`);
    }

    return {
      id: row.id,
      title: row.title,
      language: row.language,
      ciphertext: row.ciphertext,
      iv: row.iv,
      salt: row.salt,
      kdfMode: row.kdf_mode,
      burnAfterRead: row.burn_after_read === 1,
      burnedNow: shouldBurn,
      readCount: nextCount,
      maxReads: row.max_reads,
      expiresAt: row.expires_at,
      createdAt: row.created_at,
    };
  }

  function listActiveMetadata() {
    purgeExpired();
    return db.prepare(`
      SELECT id, title, language, kdf_mode, burn_after_read, max_reads, read_count, expires_at, created_at, length(ciphertext) AS payload_bytes
      FROM bins ORDER BY created_at DESC LIMIT 50
    `).all();
  }

  function deleteBinById(id) {
    const info = db.prepare("DELETE FROM bins WHERE id = ?").run(id);
    if (info.changes > 0) {
      recordAudit("BIN_PURGED_ADMIN", id, "vault-admin", "revoked by operator");
      return true;
    }
    return false;
  }

  function recordAudit(action, binId, actor, detail) {
    db.prepare(`
      INSERT INTO vault_audit_log (action, bin_id, actor, detail, created_at)
      VALUES (?, ?, ?, ?, ?)
    `).run(action, binId, actor, detail, new Date().toISOString());
  }

  function listAuditEvents() {
    return db.prepare(`
      SELECT id, action, bin_id, actor, detail, created_at
      FROM vault_audit_log ORDER BY id DESC LIMIT 40
    `).all();
  }

  function ping() {
    db.prepare("SELECT 1 AS ok").get();
  }

  function close() {
    db.close();
  }

  return {
    dbPath,
    createBin,
    fetchAndConsumeBin,
    listActiveMetadata,
    deleteBinById,
    recordAudit,
    listAuditEvents,
    ping,
    close,
  };
}

module.exports = { openVaultStore };
