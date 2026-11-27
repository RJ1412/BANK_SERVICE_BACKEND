/**
 * Minimal Authenticated Encrypted Envelope for Private Branch-to-Branch Messaging.
 *  - Confidentiality: AES-128-CBC
 *  - Integrity: AES-128-CBC-MAC
 *  - Non-repudiation: ElGamal Digital Signature
 *  - Replay Protection: Timestamp window + Nonce cache
 */

const {
  encryptAesCbc,
  decryptAesCbc,
  computeCbcMac,
  constantTimeEqualHex,
  randomBytes,
  bytesToHex,
  utf8ToBytes,
} = require("./aes128Cbc");
const { signElGamal, verifyElGamal } = require("./elgamal");

class ReplayGuard {
  constructor(windowMs = 5 * 60 * 1000, maxEntries = 2000) {
    this.windowMs = windowMs;
    this.maxEntries = maxEntries;
    this.seenNonces = new Map();
  }

  checkAndRecord(nonce, timestamp, now = Date.now()) {
    if (!nonce || typeof nonce !== "string") {
      return { ok: false, reason: "Missing nonce" };
    }
    if (typeof timestamp !== "number" || Number.isNaN(timestamp)) {
      return { ok: false, reason: "Invalid timestamp" };
    }
    if (Math.abs(now - timestamp) > this.windowMs) {
      return { ok: false, reason: "Timestamp outside allowed replay window" };
    }
    if (this.seenNonces.has(nonce)) {
      return { ok: false, reason: "Replay attack detected: duplicate nonce" };
    }
    this.seenNonces.set(nonce, timestamp);
    if (this.seenNonces.size > this.maxEntries) {
      const oldestKey = this.seenNonces.keys().next().value;
      this.seenNonces.delete(oldestKey);
    }
    return { ok: true };
  }
}

function canonicalHeader(meta) {
  return [
    meta.id || "",
    meta.senderId || "",
    meta.recipientId || "",
    meta.senderBranch || "",
    meta.recipientBranch || "",
    meta.msgType || "",
    String(meta.timestamp || 0),
    meta.nonce || "",
    String(meta.seq || 0),
    meta.ivHex || "",
    meta.ciphertextHex || "",
  ].join("|");
}

function sealEnvelope({
  plaintext,
  senderId,
  recipientId,
  senderBranch,
  recipientBranch,
  msgType = "CHAT",
  seq = 1,
  encKey,
  macKey,
  signingPrivateKey,
  timestamp = Date.now(),
  nonce = null,
}) {
  const msgNonce = nonce || bytesToHex(randomBytes(12));
  const id = `MSG-${timestamp}-${msgNonce.slice(0, 8)}`;
  const { ivHex, ciphertextHex } = encryptAesCbc(plaintext, encKey);

  const meta = {
    id,
    senderId,
    recipientId,
    senderBranch,
    recipientBranch,
    msgType,
    timestamp,
    nonce: msgNonce,
    seq,
    ivHex,
    ciphertextHex,
  };

  const headerStr = canonicalHeader(meta);
  const macHex = computeCbcMac(utf8ToBytes(headerStr), macKey);
  const signature = signingPrivateKey
    ? signElGamal(`${headerStr}|${macHex}`, signingPrivateKey)
    : null;

  return {
    ...meta,
    macHex,
    signature,
  };
}

function openEnvelope(
  envelope,
  { encKey, macKey, senderPublicKey = null, replayGuard = null, now = Date.now() }
) {
  const checks = {
    replayOk: true,
    macOk: false,
    signatureOk: true,
    decryptedOk: false,
  };

  if (!envelope || !envelope.ivHex || !envelope.ciphertextHex || !envelope.macHex) {
    return { ok: false, reason: "Malformed encrypted envelope", checks };
  }

  if (replayGuard) {
    const replay = replayGuard.checkAndRecord(envelope.nonce, envelope.timestamp, now);
    if (!replay.ok) {
      checks.replayOk = false;
      return { ok: false, reason: replay.reason, checks };
    }
  }

  const headerStr = canonicalHeader(envelope);
  const expectedMac = computeCbcMac(utf8ToBytes(headerStr), macKey);
  checks.macOk = constantTimeEqualHex(expectedMac, envelope.macHex);
  if (!checks.macOk) {
    return { ok: false, reason: "Integrity check failed (CBC-MAC mismatch)", checks };
  }

  if (envelope.signature && senderPublicKey) {
    checks.signatureOk = verifyElGamal(
      `${headerStr}|${envelope.macHex}`,
      envelope.signature,
      senderPublicKey
    );
    if (!checks.signatureOk) {
      return { ok: false, reason: "Digital signature verification failed", checks };
    }
  } else if (envelope.msgType === "TRANSFER_REQUEST" || envelope.msgType === "TRANSFER_RESPONSE") {
    checks.signatureOk = false;
    return { ok: false, reason: "Missing required ElGamal signature for transfer", checks };
  }

  try {
    const plaintext = decryptAesCbc(envelope.ciphertextHex, envelope.ivHex, encKey);
    checks.decryptedOk = true;
    return { ok: true, plaintext, checks };
  } catch (err) {
    return { ok: false, reason: `Decryption failed: ${err.message}`, checks };
  }
}

module.exports = {
  ReplayGuard,
  sealEnvelope,
  openEnvelope,
  canonicalHeader,
};
