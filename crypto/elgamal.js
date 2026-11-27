/* global BigInt */
/**
 * Pure-JS ElGamal Digital Signature scheme (BigInt).
 * Syllabus mapping: Chapter 2 (Elgamal cryptosystem), Chapter 3 (Public key distribution).
 * Zero external crypto libraries used.
 */

const { aesDigest128, bytesToHex, utf8ToBytes } = require("./aes128Cbc");
const { SAFE_PRIME, GENERATOR, modPow, randomBigIntBits } = require("./diffieHellman");

function gcd(a, b) {
  let x = a < 0n ? -a : a;
  let y = b < 0n ? -b : b;
  while (y !== 0n) {
    const t = x % y;
    x = y;
    y = t;
  }
  return x;
}

function modInverse(a, m) {
  let m0 = m;
  let x0 = 0n;
  let x1 = 1n;
  let aa = ((a % m) + m) % m;
  if (m === 1n) return 0n;
  while (aa > 1n) {
    if (m === 0n) throw new Error("Modular inverse does not exist");
    const q = aa / m;
    let t = m;
    m = aa % m;
    aa = t;
    t = x0;
    x0 = x1 - q * x0;
    x1 = t;
  }
  if (x1 < 0n) x1 += m0;
  return x1;
}

/**
 * Generate an ElGamal keypair (p, g, y = g^x mod p) and private key x.
 */
function generateElGamalKeyPair(seedPrivateHex = null) {
  const p = SAFE_PRIME;
  const g = GENERATOR;
  let x;
  if (seedPrivateHex) {
    x = (BigInt("0x" + seedPrivateHex) % (p - 3n)) + 2n;
  } else {
    x = (randomBigIntBits(224) % (p - 3n)) + 2n;
  }
  const y = modPow(g, x, p);
  return {
    publicKey: {
      p: p.toString(16),
      g: g.toString(16),
      y: y.toString(16),
    },
    privateKey: {
      p: p.toString(16),
      g: g.toString(16),
      x: x.toString(16),
    },
  };
}

/**
 * Map arbitrary message string to an integer in [1, p - 2] using AES-128 Davies-Meyer digest.
 */
function hashMessageToScalar(messageStr, p) {
  const d1 = aesDigest128(utf8ToBytes("ELGAMAL-H1|" + messageStr));
  const d2 = aesDigest128(utf8ToBytes("ELGAMAL-H2|" + messageStr));
  const combined = BigInt("0x" + bytesToHex(d1) + bytesToHex(d2));
  return (combined % (p - 2n)) + 1n;
}

/**
 * Sign a message using ElGamal Digital Signature:
 * r = g^k mod p
 * s = (H(m) - x*r) * k^-1 mod (p - 1)
 */
function signElGamal(messageStr, privateKey) {
  const p = BigInt("0x" + privateKey.p);
  const g = BigInt("0x" + privateKey.g);
  const x = BigInt("0x" + privateKey.x);
  const pMinus1 = p - 1n;
  const hm = hashMessageToScalar(messageStr, p);

  let k;
  let attempts = 0;
  while (attempts < 256) {
    attempts++;
    k = (randomBigIntBits(224) % (pMinus1 - 2n)) + 2n;
    if (gcd(k, pMinus1) === 1n) {
      const r = modPow(g, k, p);
      const kInv = modInverse(k, pMinus1);
      let s = ((hm - x * r) * kInv) % pMinus1;
      if (s < 0n) s += pMinus1;
      if (s !== 0n) {
        return {
          r: r.toString(16),
          s: s.toString(16),
        };
      }
    }
  }
  throw new Error("Failed to find valid ephemeral k for ElGamal signature");
}

/**
 * Verify ElGamal Digital Signature:
 * Checks 0 < r < p, 0 <= s < p - 1, and g^H(m) === (y^r * r^s) mod p
 */
function verifyElGamal(messageStr, signature, publicKey) {
  try {
    if (!signature || !signature.r || !signature.s || !publicKey || !publicKey.y) {
      return false;
    }
    const p = BigInt("0x" + publicKey.p);
    const g = BigInt("0x" + publicKey.g);
    const y = BigInt("0x" + publicKey.y);
    const r = BigInt("0x" + signature.r);
    const s = BigInt("0x" + signature.s);

    if (r <= 0n || r >= p || s < 0n || s >= p - 1n) {
      return false;
    }

    const hm = hashMessageToScalar(messageStr, p);
    const lhs = modPow(g, hm, p);
    const rhs = (modPow(y, r, p) * modPow(r, s, p)) % p;
    return lhs === rhs;
  } catch {
    return false;
  }
}

module.exports = {
  generateElGamalKeyPair,
  signElGamal,
  verifyElGamal,
  hashMessageToScalar,
};
