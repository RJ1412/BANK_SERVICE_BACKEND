require("dotenv").config();
const path = require("path");
const fs = require("fs");
const express = require("express");
const cors = require("cors");
const socketIo = require("socket.io");
const { BankStore } = require("./store");

function createBankingServer({ dataFile } = {}) {
  const app = express();
  const port = parseInt(process.env.PORT || "8000", 10);
  const corsOrigin = process.env.CORS_ORIGIN || "*";
  const store = new BankStore(dataFile);

  // Bootstrap initial admin from environment variables if none exists
  if (!store.hasAdmin() && process.env.ADMIN_USER_ID && process.env.ADMIN_PASSWORD) {
    store.createUser({
      userId: process.env.ADMIN_USER_ID,
      password: process.env.ADMIN_PASSWORD,
      branchId: process.env.ADMIN_BRANCH_ID || "HQ",
      role: "admin",
    });
    console.log(`Bootstrapped initial admin: ${process.env.ADMIN_USER_ID}`);
  }

  // Ensure the 3 default banking users exist
  const defaultUsers = [
    {
      userId: process.env.USER_A_ID || "branch_a_officer",
      password: process.env.USER_A_PASSWORD || "BranchA@123",
      branchId: "BRANCH_A",
      role: "officer",
    },
    {
      userId: process.env.USER_B_ID || "branch_b_manager",
      password: process.env.USER_B_PASSWORD || "BranchB@123",
      branchId: "BRANCH_B",
      role: "manager",
    },
    {
      userId: process.env.USER_HQ_ID || "hq_admin",
      password: process.env.USER_HQ_PASSWORD || "HqAdmin@123",
      branchId: "HQ",
      role: "admin",
    },
  ];
  for (const u of defaultUsers) {
    if (!store.state.users[u.userId]) {
      store.createUser(u);
    }
  }

  app.use(cors({ origin: corsOrigin }));
  app.use(express.json());

  function extractToken(req) {
    const auth = req.headers.authorization || "";
    if (auth.startsWith("Bearer ")) return auth.slice(7);
    return null;
  }

  function requireAuth(req, res, next) {
    const token = extractToken(req);
    const session = store.validateSession(token);
    if (!session) {
      return res.status(401).json({ error: "Unauthorized or session expired" });
    }
    req.session = session;
    req.token = token;
    next();
  }

  function requireAdmin(req, res, next) {
    if (req.session.role !== "admin") {
      return res.status(403).json({ error: "Admin role required" });
    }
    next();
  }

  app.get("/api/health", (req, res) => {
    res.json({ status: "ok", service: "banking-secure-messaging" });
  });

  // Authentication
  app.post("/api/auth/login", (req, res) => {
    const { userId, password } = req.body || {};
    if (!userId || !password) {
      return res.status(400).json({ error: "userId and password are required" });
    }
    const result = store.login(userId.trim(), password);
    if (!result.ok) {
      return res.status(result.status).json({ error: result.error });
    }
    return res.json({
      token: result.token,
      user: result.user,
      privateKeys: result.privateKeys,
    });
  });

  app.post("/api/auth/logout", requireAuth, (req, res) => {
    store.logout(req.token);
    res.json({ ok: true });
  });

  app.get("/api/auth/me", requireAuth, (req, res) => {
    const user = store.state.users[req.session.userId];
    res.json({
      user: store.sanitizeUser(user),
      privateKeys: store.getPrivateKeys(user),
    });
  });

  app.post("/api/auth/public-key", requireAuth, (req, res) => {
    const { elgamalPublicKey } = req.body || {};
    if (!elgamalPublicKey || !elgamalPublicKey.y) {
      return res.status(400).json({ error: "Valid elgamalPublicKey required" });
    }
    const updated = store.setPublicKey(req.session.userId, elgamalPublicKey);
    res.json({ user: updated });
  });

  // Admin-only user management (no public sign-up)
  app.get("/api/admin/users", requireAuth, requireAdmin, (req, res) => {
    res.json({ users: store.listUsers() });
  });

  app.post("/api/admin/users", requireAuth, requireAdmin, (req, res) => {
    const { userId, password, branchId, role } = req.body || {};
    try {
      const created = store.createUser({
        userId: (userId || "").trim(),
        password,
        branchId: (branchId || "").trim(),
        role: role || "officer",
      });
      res.status(201).json({ user: created });
    } catch (err) {
      res.status(400).json({ error: err.message });
    }
  });

  // Authenticated peer directory
  app.get("/api/users/peers", requireAuth, (req, res) => {
    const peers = store.listUsers().filter((u) => u.userId !== req.session.userId);
    res.json({ peers });
  });

  // Branch account lookup for replying to data requests
  app.get("/api/accounts/:accountId", requireAuth, (req, res) => {
    const acct = store.getBranchAccount(req.params.accountId);
    if (!acct) {
      return res.status(404).json({ error: "Account not found" });
    }
    if (req.session.role !== "admin" && acct.branchId !== req.session.branchId) {
      return res.status(403).json({ error: "Account belongs to another branch" });
    }
    res.json({ account: acct });
  });

  // Diffie-Hellman key exchange per 1-to-1 conversation
  app.get("/api/conversations/:peerId/dh", requireAuth, (req, res) => {
    const conv = store.getConversation(req.session.userId, req.params.peerId);
    res.json({ conversationId: conv.id, dhKeys: conv.dhKeys || {} });
  });

  app.post("/api/conversations/:peerId/dh", requireAuth, (req, res) => {
    const peerId = req.params.peerId;
    if (!store.state.users[peerId]) {
      return res.status(404).json({ error: "Peer user not found" });
    }
    const { dhPublicKey } = req.body || {};
    if (!dhPublicKey) {
      return res.status(400).json({ error: "dhPublicKey required" });
    }
    const conv = store.upsertDhKey(req.session.userId, peerId, req.session.userId, dhPublicKey);
    io.to(`user:${peerId}`).emit("private:dh", {
      fromUserId: req.session.userId,
      dhPublicKey,
      conversationId: conv.id,
    });
    res.json({ conversationId: conv.id, dhKeys: conv.dhKeys });
  });

  // Private conversation history (strictly restricted to participants)
  app.get("/api/conversations/:peerId/messages", requireAuth, (req, res) => {
    const messages = store.getConversationMessages(req.session.userId, req.params.peerId);
    if (messages === null) {
      return res.status(403).json({ error: "Forbidden: not a participant" });
    }
    res.json({ messages });
  });

  app.get("/api/conversations/by-id/:conversationId/messages", requireAuth, (req, res) => {
    const messages = store.getConversationMessagesById(
      req.session.userId,
      req.params.conversationId
    );
    if (messages === null) {
      return res.status(403).json({ error: "Forbidden: cannot read another user's conversation" });
    }
    res.json({ messages });
  });

  // Send encrypted envelope in 1-to-1 conversation
  app.post("/api/conversations/:peerId/messages", requireAuth, (req, res) => {
    const peerId = req.params.peerId;
    const peer = store.state.users[peerId];
    if (!peer) {
      return res.status(404).json({ error: "Recipient user not found" });
    }
    const envelope = req.body;
    if (!envelope || !envelope.ciphertextHex || !envelope.ivHex || !envelope.macHex) {
      return res.status(400).json({ error: "Invalid encrypted envelope" });
    }
    const securedEnvelope = {
      ...envelope,
      senderId: req.session.userId,
      recipientId: peerId,
      senderBranch: req.session.branchId,
      recipientBranch: peer.branchId,
    };
    const saved = store.saveEncryptedMessage(securedEnvelope);
    io.to(`user:${peerId}`).emit("private:message", saved);
    io.to(`user:${req.session.userId}`).emit("private:message", saved);
    res.status(201).json({ message: saved });
  });

  // Serve built frontend only when not explicitly disabled
  const frontendBuildPath = path.join(__dirname, "..", "frontend", "build");
  if (process.env.SERVE_FRONTEND !== "false" && fs.existsSync(frontendBuildPath)) {
    if (fs.existsSync(frontendBuildPath)) {
      app.use(express.static(frontendBuildPath));
      app.get("*", (req, res, next) => {
        if (req.path.startsWith("/api/") || req.path.startsWith("/socket.io/")) {
          return next();
        }
        res.sendFile(path.join(frontendBuildPath, "index.html"));
      });
    }
  }

  const server = app.listen(port, () => {
    console.log(`Banking Secure Messaging Server listening on port ${port}`);
  });

  const io = socketIo(server, {
    cors: { origin: corsOrigin, methods: ["GET", "POST"] },
  });

  io.use((socket, next) => {
    const token = socket.handshake.auth && socket.handshake.auth.token;
    const session = store.validateSession(token);
    if (!session) {
      return next(new Error("Unauthorized"));
    }
    socket.session = session;
    next();
  });

  io.on("connection", (socket) => {
    socket.join(`user:${socket.session.userId}`);
  });

  return { app, server, io, store };
}

if (require.main === module) {
  createBankingServer();
}

module.exports = { createBankingServer };
