const express = require("express");
const mysql   = require("mysql2");
const cors    = require("cors");
const bcrypt  = require("bcrypt");
const crypto  = require("crypto");

const app = express();

/* ================= CONFIG ================= */
const PORT        = process.env.PORT        || 3001;
const SALT_ROUNDS = 10;

/* ================= TOKEN STORE (in-memory) ================= */
// Maps token -> { id, name, createdAt }
// For production use Redis or a DB table; fine for local dev
const tokens = new Map();

function createToken(user) {
  const token = crypto.randomBytes(32).toString("hex");
  tokens.set(token, { id: user.id, name: user.name, createdAt: Date.now() });
  return token;
}

function getUserFromToken(req) {
  const auth = req.headers["authorization"] || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : null;
  if (!token) return null;
  const user = tokens.get(token);
  if (!user) return null;
  // Expire tokens after 24 hours
  if (Date.now() - user.createdAt > 1000 * 60 * 60 * 24) {
    tokens.delete(token);
    return null;
  }
  return user;
}

/* ================= MIDDLEWARE ================= */
app.use(cors({
  origin: (origin, cb) => {
    const allowed = !origin || /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin);
    cb(null, allowed);
  },
  credentials: true
}));

app.use(express.json({ limit: "10kb" }));

/* ================= DB CONNECTION ================= */
const db = mysql.createConnection({
  host:     process.env.DB_HOST     || "localhost",
  user:     process.env.DB_USER     || "root",
  password: process.env.DB_PASSWORD || "surya2006",
  database: process.env.DB_NAME     || "fruitshop"
});

db.connect(err => {
  if (err) { console.error("❌ MySQL connection failed:", err.message); process.exit(1); }
  console.log("✅ MySQL Connected");
});

/* ================= VALIDATORS ================= */
function isValidEmail(email) { return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email); }
function isValidPhone(phone)  { return /^[6-9][0-9]{9}$/.test(phone); }

/* ================= AUTH MIDDLEWARE ================= */
function requireLogin(req, res, next) {
  const user = getUserFromToken(req);
  if (!user) return res.status(401).json({ message: "Login required" });
  req.user = user;
  next();
}

/* ================= REGISTER ================= */
app.post("/api/register", async (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password)       return res.status(400).json({ message: "All fields are required" });
  if (name.trim().length < 2)             return res.status(400).json({ message: "Name must be at least 2 characters" });
  if (!isValidEmail(email))               return res.status(400).json({ message: "Invalid email address" });
  if (password.length < 6)               return res.status(400).json({ message: "Password must be at least 6 characters" });

  db.query("SELECT id FROM users WHERE email = ?", [email.toLowerCase()], async (err, rows) => {
    if (err) return res.status(500).json({ message: "Server error" });
    if (rows.length > 0) return res.status(409).json({ message: "An account with this email already exists" });

    try {
      const hash = await bcrypt.hash(password, SALT_ROUNDS);
      db.query(
        "INSERT INTO users (name, email, password) VALUES (?, ?, ?)",
        [name.trim(), email.toLowerCase(), hash],
        (err) => {
          if (err) { console.error("REGISTER ERROR:", err); return res.status(500).json({ message: "Registration failed" }); }
          res.status(201).json({ message: "Account created successfully. Please login." });
        }
      );
    } catch (err) {
      console.error("bcrypt error:", err);
      res.status(500).json({ message: "Server error" });
    }
  });
});

/* ================= LOGIN ================= */
app.post("/api/login", (req, res) => {
  const { email, password } = req.body;
  if (!email || !password)  return res.status(400).json({ message: "Email and password are required" });
  if (!isValidEmail(email)) return res.status(400).json({ message: "Invalid email address" });

  db.query("SELECT * FROM users WHERE email = ?", [email.toLowerCase()], async (err, result) => {
    if (err) return res.status(500).json({ message: "Server error" });
    if (result.length === 0) return res.status(401).json({ message: "Invalid email or password" });

    const user  = result[0];
    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(401).json({ message: "Invalid email or password" });

    const token = createToken(user);
    console.log("✅ Login:", user.name);
    res.json({ message: "Login successful", token, user: { id: user.id, name: user.name } });
  });
});

/* ================= LOGOUT ================= */
app.post("/api/logout", (req, res) => {
  const auth  = req.headers["authorization"] || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : null;
  if (token) tokens.delete(token);
  res.json({ message: "Logged out successfully" });
});

/* ================= PLACE ORDER ================= */
app.post("/api/order", requireLogin, (req, res) => {
  const { items, phone, address } = req.body;

  if (!items || !Array.isArray(items) || items.length === 0)
    return res.status(400).json({ message: "Cart is empty" });
  if (!phone || !isValidPhone(phone))
    return res.status(400).json({ message: "Invalid phone number (10 digits required)" });
  if (!address || address.trim().length < 10)
    return res.status(400).json({ message: "Please provide a complete delivery address" });

  const safeItems = items.map(i => ({
    fruit: String(i.fruit).slice(0, 50),
    qty:   Math.max(1, parseInt(i.qty)   || 1),
    price: Math.max(0, parseInt(i.price) || 0)
  }));

  db.query(
    "INSERT INTO orders (user_id, items, phone, address, created_at) VALUES (?, ?, ?, ?, NOW())",
    [req.user.id, JSON.stringify(safeItems), phone, address.trim()],
    (err, result) => {
      if (err) { console.error("ORDER INSERT ERROR:", err); return res.status(500).json({ message: "Failed to save order" }); }
      res.json({ message: "Order placed successfully", orderId: result.insertId });
    }
  );
});

/* ================= GET MY ORDERS ================= */
app.get("/api/orders", requireLogin, (req, res) => {
  db.query(
    "SELECT * FROM orders WHERE user_id = ? ORDER BY created_at DESC",
    [req.user.id],
    (err, result) => {
      if (err) return res.status(500).json({ message: "Server error" });
      res.json(result);
    }
  );
});

/* ================= 404 / ERROR ================= */
app.use((req, res) => res.status(404).json({ message: "Route not found" }));
app.use((err, req, res, _next) => { console.error(err); res.status(500).json({ message: "Internal server error" }); });

/* ================= START ================= */
app.listen(PORT, () => console.log(`🚀 Server running on http://localhost:${PORT}`));
