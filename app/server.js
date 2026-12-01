// Meridian Expenses API - zero-dependency Node.js service (node:http + node:sqlite).
// CA2 Secure Programming: baseline ("clean") codebase for the security pipeline.
//
// Security posture (clean baseline):
//  - All SQL uses prepare() with bound parameters (CWE-89 mitigated).
//  - Passwords: PBKDF2-SHA256, 100k iterations, per-user salt, constant-time compare.
//  - Sessions: HMAC-SHA256 signed token in an httpOnly, SameSite=Strict cookie.
//  - Authorisation: ownership checks on claim reads, role checks on approval/admin,
//    self-approval forbidden, server-side validation of claim amounts.
import http from "node:http";
import { DatabaseSync } from "node:sqlite";
import { pbkdf2Sync, timingSafeEqual, createHmac, randomUUID } from "node:crypto";

const PORT = Number(process.env.PORT ?? 3000);
const SESSION_SECRET = process.env.SESSION_SECRET ?? "";
const SESSION_TTL_SECONDS = 900; // 15 minutes

if (!SESSION_SECRET || SESSION_SECRET.length < 16) {
  console.error("FATAL: SESSION_SECRET environment variable must be set (min 16 chars).");
  process.exit(1);
}

// ---------- Database (in-memory, seeded per start) ----------
const db = new DatabaseSync(":memory:");
db.exec(`
  CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    full_name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('staff','finance','admin')),
    pw_salt TEXT NOT NULL,
    pw_hash TEXT NOT NULL
  );
  CREATE TABLE claims (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER NOT NULL REFERENCES users(id),
    title TEXT NOT NULL,
    amount_cents INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved')),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
`);

function hashPassword(password, saltHex) {
  const salt = Buffer.from(saltHex, "hex");
  return pbkdf2Sync(password, salt, 100000, 32, "sha256").toString("hex");
}

function seedUser(username, fullName, role, password) {
  const saltHex = randomUUID().replaceAll("-", "");
  const hash = hashPassword(password, saltHex);
  db.prepare("INSERT INTO users (username, full_name, role, pw_salt, pw_hash) VALUES (?, ?, ?, ?, ?)")
    .run(username, fullName, role, saltHex, hash);
}

seedUser("jdoe", "Jane Doe", "staff", "Doe-Passw0rd!");
seedUser("rsmith", "Rob Smith", "staff", "Smith-Passw0rd!");
seedUser("achen", "Ada Chen", "finance", "Chen-Passw0rd!");
seedUser("admin", "System Admin", "admin", "Admin-Passw0rd!");

// ---------- Session tokens: base64url(payload).hex(hmac) ----------
function b64url(buf) {
  return Buffer.from(buf).toString("base64url");
}

function sign(payload) {
  const body = b64url(JSON.stringify(payload));
  const mac = createHmac("sha256", SESSION_SECRET).update(body).digest("hex");
  return `${body}.${mac}`;
}

function verify(token) {
  if (typeof token !== "string") return null;
  const [body, mac] = token.split(".");
  if (!body || !mac) return null;
  const expected = createHmac("sha256", SESSION_SECRET).update(body).digest("hex");
  const a = Buffer.from(mac, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    if (typeof payload.exp !== "number" || Date.now() / 1000 > payload.exp) return null;
    return payload;
  } catch {
    return null;
  }
}

function currentUser(req) {
  const cookies = req.headers.cookie ?? "";
  for (const part of cookies.split(";")) {
    const [k, ...rest] = part.trim().split("=");
    if (k === "meridian_session") return verify(rest.join("="));
  }
  return null;
}

// ---------- Request/response helpers ----------
function json(res, status, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(body),
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  res.end(body);
}

const AMOUNT_LIMIT_CENTS = 500000; // company policy: claims must not exceed EUR 5,000.00

async function readBody(req) {
  let data = "";
  for await (const chunk of req) data += chunk;
  try {
    return JSON.parse(data || "{}");
  } catch {
    return null;
  }
}

// ---------- Routing ----------
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const path = url.pathname;
  const method = req.method;

  if (method === "POST" && path === "/api/login") {
    const body = await readBody(req);
    if (!body || typeof body.username !== "string" || typeof body.password !== "string") {
      return json(res, 400, { error: "Bad request" });
    }
    // Bound parameters; generic failure message; constant-time comparison.
    const user = db.prepare("SELECT id, role, pw_salt, pw_hash FROM users WHERE username = ?").get(body.username);
    const candidate = user ? Buffer.from(hashPassword(body.password, user.pw_salt), "utf8") : Buffer.alloc(32);
    const stored = user ? Buffer.from(user.pw_hash, "utf8") : Buffer.alloc(32);
    if (!user || !timingSafeEqual(candidate, stored)) {
      return json(res, 401, { error: "Invalid credentials" });
    }
    const token = sign({ uid: user.id, role: user.role, exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS });
    return json(res, 200, { ok: true }, {
      "Set-Cookie": `meridian_session=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_TTL_SECONDS}`,
    });
  }

  if (method === "GET" && path === "/health") {
    return json(res, 200, { ok: true });
  }

  // Every route below requires a valid session.
  const user = currentUser(req);
  if (!user) {
    return json(res, 401, { error: "Authentication required" });
  }

  if (method === "GET" && path === "/api/me") {
    const row = db.prepare("SELECT id, username, full_name, role FROM users WHERE id = ?").get(user.uid);
    return json(res, 200, { id: row.id, username: row.username, full_name: row.full_name, role: row.role });
  }

  if (method === "GET" && path === "/api/claims") {
    const rows = db.prepare("SELECT id, title, amount_cents, status, created_at FROM claims WHERE owner_id = ? ORDER BY id DESC").all(user.uid);
    return json(res, 200, { claims: rows });
  }

  let m;
  if (method === "POST" && path === "/api/claims") {
    const body = await readBody(req);
    const amountCents = body ? Math.round(Number(body.amount) * 100) : NaN;
    if (!body || typeof body.title !== "string" || body.title.trim() === "" || !Number.isFinite(amountCents)) {
      return json(res, 400, { error: "Title and numeric amount are required" });
    }
    // Business rule: amounts must be positive and within the company limit.
    if (amountCents <= 0 || amountCents > AMOUNT_LIMIT_CENTS) {
      return json(res, 400, { error: "Amount must be between 0 and 5000.00 EUR" });
    }
    const result = db.prepare("INSERT INTO claims (owner_id, title, amount_cents) VALUES (?, ?, ?)")
      .run(user.uid, body.title.trim(), amountCents);
    const claim = db.prepare("SELECT id, title, amount_cents, status, created_at FROM claims WHERE id = ?").get(Number(result.lastInsertRowid));
    return json(res, 201, { claim });
  }

  if (method === "GET" && (m = path.match(/^\/api\/claims\/(\d+)$/))) {
    const id = Number(m[1]);
    // Ownership check: requesters may only read their own claim.
    const claim = db.prepare("SELECT id, title, amount_cents, status, created_at FROM claims WHERE id = ? AND owner_id = ?").get(id, user.uid);
    if (!claim) return json(res, 404, { error: "Claim not found" });
    return json(res, 200, { claim });
  }

  if (method === "POST" && (m = path.match(/^\/api\/claims\/(\d+)\/approve$/))) {
    const id = Number(m[1]);
    const claim = db.prepare("SELECT id, owner_id, status FROM claims WHERE id = ?").get(id);
    if (!claim) return json(res, 404, { error: "Claim not found" });
    if (user.role !== "finance" && user.role !== "admin") {
      return json(res, 403, { error: "Only finance or admin may approve claims" });
    }
    if (claim.owner_id === user.uid) {
      return json(res, 403, { error: "Self-approval is not permitted" });
    }
    if (claim.status !== "pending") {
      return json(res, 409, { error: "Claim already processed" });
    }
    db.prepare("UPDATE claims SET status = 'approved' WHERE id = ?").run(id);
    return json(res, 200, { ok: true, status: "approved" });
  }

  if (method === "GET" && path === "/api/claims/search") {
    const q = url.searchParams.get("q") ?? "";
    // Bound parameter + escaped LIKE; search is restricted to the requester's own claims.
    const escaped = q.replaceAll("\\", "\\\\").replaceAll("%", "\\%").replaceAll("_", "\\_");
    const rows = db.prepare(
      "SELECT id, title, amount_cents, status, created_at FROM claims WHERE owner_id = ? AND title LIKE ? ESCAPE '\\' ORDER BY id DESC"
    ).all(user.uid, `%${escaped}%`);
    return json(res, 200, { claims: rows });
  }

  if (method === "GET" && path === "/api/admin/users") {
    if (user.role !== "admin") {
      return json(res, 403, { error: "Admin role required" });
    }
    const rows = db.prepare("SELECT id, username, full_name, role FROM users ORDER BY id").all();
    return json(res, 200, { users: rows });
  }

  return json(res, 404, { error: "Not found" });
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`LISTENING ${server.address().port}`);
});
