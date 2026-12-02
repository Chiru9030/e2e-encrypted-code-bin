const crypto = require("node:crypto");

function parseIntBounded(raw, fallback, min, max) {
  const num = Number.parseInt(String(raw || ""), 10);
  if (!Number.isFinite(num)) return fallback;
  return Math.max(min, Math.min(max, num));
}

function loadConfig(env = process.env) {
  const host = (env.HOST || "0.0.0.0").trim();
  const port = parseIntBounded(env.PORT, 3000, 1, 65535);
  const dataDir = (env.DATA_DIR || "./data").trim();
  const adminKey = (env.VAULT_ADMIN_KEY || "").trim() || crypto.randomBytes(24).toString("hex");
  const jwtSecret = (env.JWT_SECRET || "").trim() || crypto.randomBytes(32).toString("hex");
  const displayHost = host === "0.0.0.0" || host === "::" ? "127.0.0.1" : host;
  const appBaseUrl = (env.APP_BASE_URL || "").trim() || `http://${displayHost}:${port}`;

  return {
    host,
    port,
    dataDir,
    adminKey,
    jwtSecret,
    rateLimitRpm: parseIntBounded(env.RATE_LIMIT_RPM, 120, 10, 2000),
    maxCiphertextChars: parseIntBounded(env.MAX_CIPHERTEXT_CHARS, 262144, 1024, 1048576),
    logLevel: (env.LOG_LEVEL || "info").trim().toLowerCase(),
    appBaseUrl,
  };
}

module.exports = { loadConfig };
