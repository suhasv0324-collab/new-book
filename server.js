"use strict";
const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const path = require("path");
const { Pool } = require("pg");

const PORT = process.env.PORT || 3000;
const PROD = process.env.NODE_ENV === "production";
const DAY = 24 * 60 * 60 * 1000;
const ROUNDS = 12;
const COOKIE = "kala_sid";

if (!process.env.DATABASE_URL) {
  console.error("DATABASE_URL is not set. Add your Supabase connection string as the DATABASE_URL environment variable.");
  process.exit(1);
}
const local = /localhost|127\.0\.0\.1/.test(process.env.DATABASE_URL);
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: local ? false : { rejectUnauthorized: false }, max: 5 });
pool.on("error", (e) => console.error("Database pool error:", e.message));
const q = (t, p) => pool.query(t, p);

async function init() {
  await q(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      username TEXT NOT NULL UNIQUE,
      pass_hash TEXT NOT NULL,
      records TEXT NOT NULL DEFAULT '[]',
      created BIGINT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires BIGINT NOT NULL
    );
    ALTER TABLE users ENABLE ROW LEVEL SECURITY;
    ALTER TABLE sessions ENABLE ROW LEVEL SECURITY;
  `);
  console.log("Database ready.");
}
setInterval(() => q("DELETE FROM sessions WHERE expires < $1", [Date.now()]).catch(() => {}), 3600000).unref();

const sha256 = (s) => crypto.createHash("sha256").update(s).digest("hex");
const DUMMY = bcrypt.hashSync("not-a-real-password", ROUNDS);
const USER_RE = /^[a-z0-9_]{3,30}$/;
const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const text = (res, code, msg) => res.status(code).type("text/plain").send(msg);

function getCookie(req, name) {
  for (const part of (req.headers.cookie || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === name) { try { return decodeURIComponent(part.slice(i + 1).trim()); } catch (e) { return null; } }
  }
  return null;
}
async function startSession(res, userId) {
  const token = crypto.randomBytes(32).toString("hex");
  const ttl = 30 * DAY;
  await q("INSERT INTO sessions (token_hash, user_id, expires) VALUES ($1, $2, $3)", [sha256(token), userId, Date.now() + ttl]);
  res.cookie(COOKIE, token, { httpOnly: true, sameSite: "lax", secure: PROD, path: "/", maxAge: ttl });
}
async function currentUser(req) {
  const t = getCookie(req, COOKIE);
  if (!t) return null;
  const r = await q("SELECT u.id, u.username FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = $1 AND s.expires > $2", [sha256(t), Date.now()]);
  return r.rows[0] || null;
}

const app = express();
app.set("trust proxy", 1);
app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));

const SITE_CSP = "default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";
const APP_CSP = SITE_CSP.replace("script-src 'self'", "script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com").replace("style-src 'self'", "style-src 'self' 'unsafe-inline'").replace("img-src 'self' data:", "img-src 'self' data: blob:");
app.use((req, res, next) => {
  res.setHeader("Content-Security-Policy", req.path === "/" || req.path === "/app" || req.path === "/app.html" ? APP_CSP : SITE_CSP);
  next();
});

app.use("/api", (req, res, next) => {
  res.set("Cache-Control", "no-store");
  const o = req.headers.origin;
  if (req.method !== "GET" && o) { try { if (new URL(o).host !== req.headers.host) return text(res, 403, "Request blocked."); } catch (e) { return text(res, 403, "Request blocked."); } }
  next();
});
const limiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: true, legacyHeaders: false,
  handler: (req, res) => text(res, 429, "Too many attempts. Try again in a few minutes.") });
const form = express.urlencoded({ extended: false, limit: "5kb" });

app.post("/api/signup", limiter, form, wrap(async (req, res) => {
  if (process.env.ALLOW_SIGNUP === "false") return text(res, 403, "New accounts are closed. Ask the shop owner.");
  const u = String((req.body || {}).username || "").trim().toLowerCase(), p = (req.body || {}).password;
  if (!USER_RE.test(u)) return text(res, 400, "Username: 3-30 letters, numbers or _");
  if (typeof p !== "string" || p.length < 6) return text(res, 400, "Password must be at least 6 characters");
  if (p.length > 72) return text(res, 400, "Password can be at most 72 characters");
  if ((await q("SELECT 1 FROM users WHERE username = $1", [u])).rows.length) return text(res, 409, "Username already taken");
  const hash = await bcrypt.hash(p, ROUNDS);
  let id;
  try { id = (await q("INSERT INTO users (username, pass_hash, created) VALUES ($1, $2, $3) RETURNING id", [u, hash, Date.now()])).rows[0].id; }
  catch (e) { if (e.code === "23505") return text(res, 409, "Username already taken"); throw e; }
  await startSession(res, id);
  text(res, 201, u);
}));

app.post("/api/login", limiter, form, wrap(async (req, res) => {
  const u = String((req.body || {}).username || "").trim().toLowerCase(), p = (req.body || {}).password;
  if (typeof p !== "string" || !p || p.length > 200) return text(res, 400, "Enter your username and password");
  const user = (await q("SELECT id, username, pass_hash FROM users WHERE username = $1", [u])).rows[0];
  const ok = await bcrypt.compare(p, user ? user.pass_hash : DUMMY);
  if (!user || !ok) return text(res, 401, "Wrong username or password");
  await startSession(res, user.id);
  text(res, 200, user.username);
}));

app.post("/api/logout", wrap(async (req, res) => {
  const t = getCookie(req, COOKIE);
  if (t) await q("DELETE FROM sessions WHERE token_hash = $1", [sha256(t)]);
  res.clearCookie(COOKIE, { path: "/" });
  text(res, 200, "ok");
}));

app.get("/api/me", wrap(async (req, res) => {
  const u = await currentUser(req);
  u ? text(res, 200, u.username) : text(res, 401, "Not logged in");
}));

app.get("/api/records", wrap(async (req, res) => {
  const u = await currentUser(req);
  if (!u) return text(res, 401, "Not logged in");
  const r = await q("SELECT records FROM users WHERE id = $1", [u.id]);
  res.type("application/json").send(r.rows[0].records);
}));
app.put("/api/records", express.json({ limit: "5mb" }), wrap(async (req, res) => {
  const u = await currentUser(req);
  if (!u) return text(res, 401, "Not logged in");
  if (!Array.isArray(req.body)) return text(res, 400, "Expected a list of customers");
  await q("UPDATE users SET records = $1 WHERE id = $2", [JSON.stringify(req.body), u.id]);
  text(res, 200, "saved");
}));
app.use("/api", (req, res) => text(res, 404, "Not found"));

app.get("/healthz", (req, res) => text(res, 200, "ok"));
app.get(["/", "/app"], (req, res) => res.sendFile(path.join(__dirname, "public", "app.html")));
app.use(express.static(path.join(__dirname, "public")));
app.use((req, res) => res.status(404).type("text/plain").send("Page not found"));
app.use((err, req, res, next) => {
  if (err && (err.type === "entity.parse.failed" || err.type === "entity.too.large")) return text(res, 400, "Bad request");
  console.error(err);
  text(res, 500, "Something went wrong on our side. Try again.");
});

init()
  .then(() => app.listen(PORT, () => console.log(`KALA TAILORS running on port ${PORT}`)))
  .catch((e) => { console.error("Could not set up the database:", e.message); process.exit(1); });
