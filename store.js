const fs = require("fs");
const path = require("path");
const {
  MAX_FAILED_ATTEMPTS,
  LOCKOUT_MS,
  SESSION_IDLE_MS,
  SESSION_ABSOLUTE_MS,
  hashPassword,
  verifyPassword,
  generateSessionToken,
} = require("./auth");
const { generateDhKeyPair } = require("../shared/crypto/diffieHellman");
const { generateElGamalKeyPair } = require("../shared/crypto/elgamal");

const DEFAULT_DATA_FILE = path.join(__dirname, "data", "bank_store.json");

function defaultAccounts() {
  return {
    "ACC-1001": {
      accountId: "ACC-1001",
      branchId: "BRANCH_B",
      holder: "Aarav Mehta",
      balance: 485000,
      currency: "INR",
      kycStatus: "VERIFIED_TIER_1",
      transactions: [
        { id: "TXN-901", date: "2026-11-20", type: "CREDIT", amount: 125000, note: "RTGS Settlement" },
        { id: "TXN-902", date: "2026-11-24", type: "DEBIT", amount: 40000, note: "Vendor Payout" },
      ],
    },
    "ACC-2002": {
      accountId: "ACC-2002",
      branchId: "BRANCH_A",
      holder: "Priya Nair",
      balance: 920000,
      currency: "INR",
      kycStatus: "VERIFIED_TIER_1",
      transactions: [
        { id: "TXN-811", date: "2026-11-18", type: "CREDIT", amount: 300000, note: "Treasury Inflow" },
      ],
    },
  };
}

class BankStore {
  constructor(dataFile = process.env.DATA_FILE || DEFAULT_DATA_FILE) {
    this.dataFile = dataFile;
    this.state = {
      users: {},
      sessions: {},
      conversations: {},
      messages: [],
      accounts: defaultAccounts(),
    };
    this.load();
  }

  load() {
    if (fs.existsSync(this.dataFile)) {
      const raw = fs.readFileSync(this.dataFile, "utf8");
      const parsed = JSON.parse(raw);
      this.state = {
        users: parsed.users || {},
        sessions: parsed.sessions || {},
        conversations: parsed.conversations || {},
        messages: parsed.messages || [],
        accounts: parsed.accounts || defaultAccounts(),
      };
      let updated = false;
      for (const user of Object.values(this.state.users)) {
        if (!user.dhPublicKey || !user.dhPrivateKey) {
          const dhPair = generateDhKeyPair();
          user.dhPublicKey = dhPair.publicKey;
          user.dhPrivateKey = dhPair.privateKey;
          updated = true;
        }
        if (!user.elgamalPublicKey || !user.elgamalPrivateKey) {
          const egPair = generateElGamalKeyPair();
          user.elgamalPublicKey = egPair.publicKey;
          user.elgamalPrivateKey = egPair.privateKey;
          updated = true;
        }
      }
      if (updated) this.save();
    } else {
      this.save();
    }
  }

  save() {
    fs.mkdirSync(path.dirname(this.dataFile), { recursive: true });
    fs.writeFileSync(this.dataFile, JSON.stringify(this.state, null, 2), "utf8");
  }

  hasAdmin() {
    return Object.values(this.state.users).some((u) => u.role === "admin");
  }

  createUser({ userId, password, branchId, role = "officer" }) {
    if (!userId || !branchId || !["officer", "manager", "admin"].includes(role)) {
      throw new Error("Invalid userId, branchId, or role");
    }
    if (this.state.users[userId]) {
      throw new Error("User already exists");
    }
    const passwordHash = hashPassword(password);
    const dhPair = generateDhKeyPair();
    const egPair = generateElGamalKeyPair();
    this.state.users[userId] = {
      userId,
      passwordHash,
      branchId,
      role,
      dhPublicKey: dhPair.publicKey,
      dhPrivateKey: dhPair.privateKey,
      elgamalPublicKey: egPair.publicKey,
      elgamalPrivateKey: egPair.privateKey,
      failedAttempts: 0,
      lockedUntil: 0,
      createdAt: Date.now(),
    };
    this.save();
    return this.sanitizeUser(this.state.users[userId]);
  }

  sanitizeUser(user) {
    return {
      userId: user.userId,
      branchId: user.branchId,
      role: user.role,
      dhPublicKey: user.dhPublicKey,
      elgamalPublicKey: user.elgamalPublicKey,
      createdAt: user.createdAt,
    };
  }

  getPrivateKeys(user) {
    return {
      dhPrivateKey: user.dhPrivateKey,
      elgamalPrivateKey: user.elgamalPrivateKey,
    };
  }

  login(userId, password, now = Date.now()) {
    const user = this.state.users[userId];
    if (!user) {
      return { ok: false, status: 401, error: "Invalid credentials" };
    }
    if (user.lockedUntil && now < user.lockedUntil) {
      const waitSec = Math.ceil((user.lockedUntil - now) / 1000);
      return { ok: false, status: 423, error: `Account locked. Try again in ${waitSec}s` };
    }
    if (!verifyPassword(password, user.passwordHash)) {
      user.failedAttempts = (user.failedAttempts || 0) + 1;
      if (user.failedAttempts >= MAX_FAILED_ATTEMPTS) {
        user.lockedUntil = now + LOCKOUT_MS;
        user.failedAttempts = 0;
        this.save();
        return { ok: false, status: 423, error: "Account locked due to too many failed login attempts" };
      }
      this.save();
      return { ok: false, status: 401, error: "Invalid credentials" };
    }

    user.failedAttempts = 0;
    user.lockedUntil = 0;

    // Post-authentication session rotation
    const token = generateSessionToken();
    this.state.sessions[token] = {
      token,
      userId: user.userId,
      branchId: user.branchId,
      role: user.role,
      createdAt: now,
      lastActiveAt: now,
      expiresAt: now + SESSION_ABSOLUTE_MS,
    };
    this.save();
    return {
      ok: true,
      token,
      user: this.sanitizeUser(user),
      privateKeys: this.getPrivateKeys(user),
    };
  }

  validateSession(token, now = Date.now()) {
    if (!token || !this.state.sessions[token]) return null;
    const sess = this.state.sessions[token];
    if (now > sess.expiresAt || now - sess.lastActiveAt > SESSION_IDLE_MS) {
      delete this.state.sessions[token];
      this.save();
      return null;
    }
    sess.lastActiveAt = now;
    this.save();
    return sess;
  }

  logout(token) {
    if (token && this.state.sessions[token]) {
      delete this.state.sessions[token];
      this.save();
    }
  }

  setPublicKey(userId, elgamalPublicKey) {
    const user = this.state.users[userId];
    if (!user) return null;
    user.elgamalPublicKey = elgamalPublicKey;
    this.save();
    return this.sanitizeUser(user);
  }

  listUsers() {
    return Object.values(this.state.users).map((u) => this.sanitizeUser(u));
  }

  static conversationIdFor(userA, userB) {
    return [userA, userB].sort().join("::");
  }

  isParticipant(conversationId, userId) {
    const parts = conversationId.split("::");
    return parts.length === 2 && parts.includes(userId);
  }

  upsertDhKey(userA, userB, senderId, dhPublicKey) {
    const convId = BankStore.conversationIdFor(userA, userB);
    if (!this.state.conversations[convId]) {
      this.state.conversations[convId] = {
        id: convId,
        participants: [userA, userB].sort(),
        dhKeys: {},
        createdAt: Date.now(),
      };
    }
    this.state.conversations[convId].dhKeys[senderId] = dhPublicKey;
    this.save();
    return this.state.conversations[convId];
  }

  getConversation(userA, userB) {
    const convId = BankStore.conversationIdFor(userA, userB);
    return (
      this.state.conversations[convId] || {
        id: convId,
        participants: [userA, userB].sort(),
        dhKeys: {},
      }
    );
  }

  saveEncryptedMessage(envelope) {
    const convId = BankStore.conversationIdFor(envelope.senderId, envelope.recipientId);
    const record = {
      ...envelope,
      conversationId: convId,
    };
    this.state.messages.push(record);
    this.save();
    return record;
  }

  getConversationMessages(requesterId, peerId) {
    const convId = BankStore.conversationIdFor(requesterId, peerId);
    if (!this.isParticipant(convId, requesterId)) {
      return null;
    }
    return this.state.messages.filter((m) => m.conversationId === convId);
  }

  getConversationMessagesById(requesterId, conversationId) {
    if (!this.isParticipant(conversationId, requesterId)) {
      return null;
    }
    return this.state.messages.filter((m) => m.conversationId === conversationId);
  }

  getBranchAccount(accountId) {
    return this.state.accounts[accountId] || null;
  }
}

module.exports = { BankStore };
