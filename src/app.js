const path = require("node:path");
const crypto = require("node:crypto");
const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const pino = require("pino");

const { loadConfig } = require("./config/runtime");
const { openVaultStore } = require("./config/sqliteStore");
const { createAuthMiddleware } = require("./middleware/auth");
const { buildCreateBinSchema, binIdSchema, sessionAuthSchema } = require("./middleware/validate");

function createVaultApp(overrides = {}) {
  const cfg = Object.assign({}, loadConfig(), overrides);
  const store = overrides.store || openVaultStore(cfg.dataDir);
  const auth = createAuthMiddleware(cfg);
  const logger = pino({ level: cfg.logLevel || "info" });
  const createBinSchema = buildCreateBinSchema(cfg.maxCiphertextChars);

  const app = express();
  app.disable("x-powered-by");

  app.use(
    helmet({
      frameguard: { action: "deny" },
      contentSecurityPolicy: {
        useDefaults: false,
        directives: {
          "default-src": ["'self'"],
          "script-src": ["'self'"],
          "style-src": ["'self'"],
          "img-src": ["'self'", "data:"],
          "connect-src": ["'self'"],
          "frame-ancestors": ["'none'"],
        },
      },
      referrerPolicy: { policy: "no-referrer" },
    })
  );

  app.use(express.json({ limit: "320kb" }));

  const limiter = rateLimit({
    windowMs: 60 * 1000,
    max: cfg.rateLimitRpm,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: "Rate limit exceeded; retry in 60s." },
  });
  app.use("/api/", limiter);

  app.use((req, res, next) => {
    const reqId = crypto.randomBytes(6).toString("hex");
    res.setHeader("X-Request-ID", reqId);
    next();
  });

  function healthHandler(req, res) {
    try {
      store.ping();
      return res.json({
        status: "ok",
        service: "e2e-encrypted-code-bin",
        version: "v1.0.0",
        zeroKnowledge: true,
      });
    } catch (err) {
      logger.error({ err }, "vault readiness check failed");
      return res.status(503).json({ status: "degraded", error: "database unreachable" });
    }
  }

  app.get("/healthz", healthHandler);
  app.get("/readyz", healthHandler);
  app.get("/api/health", healthHandler);

  app.post("/api/auth/session", (req, res) => {
    const parsed = sessionAuthSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid auth payload" });
    }
    if (!auth.verifyAdminPasskey(parsed.data.adminKey)) {
      store.recordAudit("AUTH_FAILURE", "", "anonymous", "invalid vault admin key");
      return res.status(401).json({ error: "Invalid vault admin key" });
    }
    const token = auth.issueSessionToken("vault-admin");
    store.recordAudit("AUTH_SUCCESS", "", "vault-admin", "issued JWT session");
    return res.json({ token, actor: "vault-admin", role: "admin", expiresIn: 28800 });
  });

  app.post("/api/bins", (req, res) => {
    const parsed = createBinSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || "Validation failed" });
    }
    const created = store.createBin(parsed.data);
    logger.info({ binId: created.id, kdf: created.kdfMode }, "encrypted bin persisted");
    return res.status(201).json(created);
  });

  app.get("/api/bins/:id", (req, res) => {
    const parsedId = binIdSchema.safeParse(req.params.id);
    if (!parsedId.success) {
      return res.status(400).json({ error: parsedId.error.issues[0]?.message || "Invalid bin id" });
    }
    const item = store.fetchAndConsumeBin(parsedId.data);
    if (!item) {
      return res.status(404).json({ error: "Encrypted bin not found, expired, or burned after reading." });
    }
    return res.json(item);
  });

  app.get("/api/vault/bins", auth.requireAdmin, (req, res) => {
    const bins = store.listActiveMetadata();
    return res.json({ bins });
  });

  app.delete("/api/vault/bins/:id", auth.requireAdmin, (req, res) => {
    const parsedId = binIdSchema.safeParse(req.params.id);
    if (!parsedId.success) {
      return res.status(400).json({ error: "Invalid bin identifier" });
    }
    const deleted = store.deleteBinById(parsedId.data);
    if (!deleted) {
      return res.status(404).json({ error: "Bin not found" });
    }
    return res.json({ purged: true, id: parsedId.data });
  });

  app.get("/api/vault/audit", auth.requireAdmin, (req, res) => {
    const events = store.listAuditEvents();
    return res.json({ events });
  });

  const publicDir = path.join(__dirname, "..", "public");
  app.use(express.static(publicDir));

  app.use((req, res, next) => {
    if (req.path.startsWith("/api/")) {
      return res.status(404).json({ error: "API route not found" });
    }
    return res.sendFile(path.join(publicDir, "index.html"));
  });

  app.use((err, req, res, next) => {
    logger.error({ err }, "unhandled application error");
    if (res.headersSent) return next(err);
    return res.status(err.status || 500).json({ error: "Internal server error" });
  });

  return { app, cfg, store, logger };
}

module.exports = { createVaultApp };
