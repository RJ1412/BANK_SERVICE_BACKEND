/* global BigInt */
/**
 * Pure-JS Diffie-Hellman Key Exchange (BigInt modular exponentiation).
 * Syllabus mapping: Chapter 2 (Diffie-Hellman), Chapter 3 (Symmetric key agreement).
 * Zero external crypto libraries used.
 */

const { aesDigest128, randomBytes, bytesToHex, utf8ToBytes } = require("./aes128Cbc");

// 256-bit prime p and generator g = 2 for interactive DH & ElGamal operations.
const SAFE_PRIME = BigInt("0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
const GENERATOR = 2n;

function modPow(base, exp, mod) {
  if (mod === 1n) return 0n;
  let result = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    e >>= 1n;
    b = (b * b) % mod;
  }
  return result;
}

function randomBigIntBits(bits = 224) {
  const byteLen = Math.ceil(bits / 8);
  const bytes = randomBytes(byteLen);
  const hex = bytesToHex(bytes);
  let val = BigInt("0x" + hex);
  const mask = (1n << BigInt(bits)) - 1n;
  val = (val & mask) | (1n << BigInt(bits - 1));
  return val;
}

function generateDhKeyPair(p = SAFE_PRIME, g = GENERATOR) {
  const privateKey = (randomBigIntBits(224) % (p - 3n)) + 2n;
  const publicKey = modPow(g, privateKey, p);
  return {
    p: p.toString(16),
    g: g.toString(16),
    privateKey: privateKey.toString(16),
    publicKey: publicKey.toString(16),
  };
}

function computeSharedSecret(peerPublicKeyHex, privateKeyHex, pHex = SAFE_PRIME.toString(16)) {
  const p = BigInt("0x" + pHex);
  const peerPub = BigInt("0x" + peerPublicKeyHex);
  const priv = BigInt("0x" + privateKeyHex);
  if (peerPub <= 1n || peerPub >= p - 1n) {
    throw new Error("Invalid Diffie-Hellman peer public key");
  }
  const secret = modPow(peerPub, priv, p);
  return secret.toString(16);
}

/**
 * Derive two independent 128-bit keys (K_enc, K_mac) from DH shared secret
 * using our syllabus AES-128 Davies-Meyer digest.
 */
function deriveSessionKeys(sharedSecretHex, contextLabel = "BANKING-E2E-V1") {
  const encInput = utf8ToBytes(`ENC|${contextLabel}|${sharedSecretHex}`);
  const macInput = utf8ToBytes(`MAC|${contextLabel}|${sharedSecretHex}`);
  const encKey = aesDigest128(encInput);
  const macKey = aesDigest128(macInput);
  return {
    encKey,
    macKey,
    encKeyHex: bytesToHex(encKey),
    macKeyHex: bytesToHex(macKey),
  };
}

module.exports = {
  SAFE_PRIME,
  GENERATOR,
  modPow,
  randomBigIntBits,
  generateDhKeyPair,
  computeSharedSecret,
  deriveSessionKeys,
};
