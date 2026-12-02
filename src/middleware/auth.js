const crypto = require("node:crypto");

function base64UrlEncode(input) {
  return Buffer.from(input).toString("base64url");
}

function signToken(payloadObj, secret) {
  const header = base64UrlEncode(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = base64UrlEncode(JSON.stringify(payloadObj));
  const signature = crypto.createHmac("sha256", secret).update(`${header}.${payload}`).digest("base64url");
  return `${header}.${payload}.${signature}`;
}

function verifyToken(token, secret) {
  const parts = String(token || "").split(".");
  if (parts.length !== 3) return null;
  const [header, payload, sig] = parts;
  const expected = crypto.createHmac("sha256", secret).update(`${header}.${payload}`).digest("base64url");
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (typeof parsed.exp !== "number" || Math.floor(Date.now() / 1000) > parsed.exp) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function constantTimeMatch(a, b) {
  const bufA = Buffer.from(String(a || ""));
  const bufB = Buffer.from(String(b || ""));
  if (bufA.length === 0 || bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function createAuthMiddleware(cfg) {
  // Store derived scrypt verifier for constant-time admin credential verification
  const salt = crypto.randomBytes(16);
  const derivedAdminHash = crypto.scryptSync(cfg.adminKey, salt, 32);

  function verifyAdminPasskey(candidate) {
    if (!candidate || typeof candidate !== "string") return false;
    const candidateHash = crypto.scryptSync(candidate.trim(), salt, 32);
    return crypto.timingSafeEqual(candidateHash, derivedAdminHash) && constantTimeMatch(candidate.trim(), cfg.adminKey);
  }

  function issueSessionToken(actor = "vault-admin") {
    const exp = Math.floor(Date.now() / 1000) + 8 * 3600;
    return signToken({ sub: actor, role: "admin", exp }, cfg.jwtSecret);
  }

  function requireAdmin(req, res, next) {
    const apiKeyHeader = req.get("X-API-Key");
    if (apiKeyHeader && verifyAdminPasskey(apiKeyHeader)) {
      req.user = { sub: "api-key-admin", role: "admin" };
      return next();
    }
    const authHeader = req.get("Authorization") || "";
    if (authHeader.toLowerCase().startsWith("bearer ")) {
      const claims = verifyToken(authHeader.slice(7).trim(), cfg.jwtSecret);
      if (claims) {
        req.user = claims;
        return next();
      }
    }
    return res.status(401).json({ error: "Operator authentication required (Bearer JWT or X-API-Key)" });
  }

  return { verifyAdminPasskey, issueSessionToken, requireAdmin };
}

module.exports = { createAuthMiddleware };
