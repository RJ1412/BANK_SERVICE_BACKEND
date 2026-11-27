/**
 * CLI script to create the initial admin account on a clean machine.
 * Usage: node backend/createAdmin.js <userId> <password> [branchId]
 */
require("dotenv").config();
const { BankStore } = require("./store");

const [, , userId, password, branchId = "HQ"] = process.argv;

if (!userId || !password) {
  console.error("Usage: node backend/createAdmin.js <userId> <password> [branchId]");
  process.exit(1);
}

const store = new BankStore();
try {
  const user = store.createUser({ userId, password, branchId, role: "admin" });
  console.log("Admin user created:", user);
} catch (err) {
  console.error("Error:", err.message);
  process.exit(1);
}
