const crypto = require("crypto");

const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1, keylen: 64 };
const MAX_FAILED_ATTEMPTS = parseInt(process.env.MAX_FAILED_ATTEMPTS || "5", 10);
const LOCKOUT_MS = parseInt(process.env.LOCKOUT_MS || String(15 * 60 * 1000), 10);
const SESSION_IDLE_MS = parseInt(process.env.SESSION_IDLE_MS || String(15 * 60 * 1000), 10);
const SESSION_ABSOLUTE_MS = parseInt(process.env.SESSION_ABSOLUTE_MS || String(8 * 60 * 60 * 1000), 10);

function hashPassword(password) {
  if (!password || typeof password !== "string" || password.length < 6) {
    throw new Error("Password must be at least 6 characters");
  }
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, SCRYPT_PARAMS.keylen, {
    N: SCRYPT_PARAMS.N,
    r: SCRYPT_PARAMS.r,
    p: SCRYPT_PARAMS.p,
  });
  return `${salt}:${derived.toString("hex")}`;
}

function verifyPassword(password, storedHash) {
  if (!password || !storedHash || !storedHash.includes(":")) return false;
  const [salt, keyHex] = storedHash.split(":");
  const expected = Buffer.from(keyHex, "hex");
  const derived = crypto.scryptSync(password, salt, expected.length, {
    N: SCRYPT_PARAMS.N,
    r: SCRYPT_PARAMS.r,
    p: SCRYPT_PARAMS.p,
  });
  return expected.length === derived.length && crypto.timingSafeEqual(expected, derived);
}

function generateSessionToken() {
  return crypto.randomBytes(32).toString("hex");
}

module.exports = {
  MAX_FAILED_ATTEMPTS,
  LOCKOUT_MS,
  SESSION_IDLE_MS,
  SESSION_ABSOLUTE_MS,
  hashPassword,
  verifyPassword,
  generateSessionToken,
};
