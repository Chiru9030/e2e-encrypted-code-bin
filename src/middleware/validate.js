const { z } = require("zod");

function buildCreateBinSchema(maxCiphertextChars) {
  const base64Regex = /^[A-Za-z0-9+/=_-]+$/;
  return z.object({
    title: z.string().trim().min(1).max(120).optional().default("Encrypted Snippet"),
    language: z.enum(["plaintext", "javascript", "python", "go", "bash", "sql", "json", "yaml", "solidity"]).optional().default("plaintext"),
    ciphertext: z.string().trim().min(8).max(maxCiphertextChars).regex(base64Regex, "ciphertext must be valid base64"),
    iv: z.string().trim().min(8).max(64).regex(base64Regex, "iv must be valid base64"),
    salt: z.string().trim().max(64).regex(/^$|^[A-Za-z0-9+/=_-]+$/, "salt must be valid base64").optional().default(""),
    kdfMode: z.enum(["fragment-key", "pbkdf2-passphrase"]).optional().default("fragment-key"),
    burnAfterRead: z.boolean().optional().default(false),
    maxReads: z.number().int().min(0).max(500).optional().default(0),
    ttlSeconds: z.number().int().min(60).max(604800).optional().default(86400),
  });
}

const binIdSchema = z.string().trim().regex(/^[a-f0-9]{16}$/, "Invalid encrypted bin identifier");

const sessionAuthSchema = z.object({
  adminKey: z.string().trim().min(8).max(256),
});

module.exports = { buildCreateBinSchema, binIdSchema, sessionAuthSchema };
