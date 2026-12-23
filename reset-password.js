// Usage: DATABASE_URL=... node reset-password.js <username> <new-password>
"use strict";
const bcrypt = require("bcryptjs");
const { Pool } = require("pg");
const [u, p] = process.argv.slice(2);
if (!process.env.DATABASE_URL || !u || !p || p.length < 6 || p.length > 72) { console.error("Usage: set DATABASE_URL, then: node reset-password.js <username> <new-password (6-72 chars)>"); process.exit(1); }
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: /localhost|127\.0\.0\.1/.test(process.env.DATABASE_URL) ? false : { rejectUnauthorized: false } });
(async () => {
  const r = await pool.query("SELECT id FROM users WHERE username = $1", [u.toLowerCase()]);
  if (!r.rows.length) { console.error("No such user."); process.exit(1); }
  await pool.query("UPDATE users SET pass_hash = $1 WHERE id = $2", [bcrypt.hashSync(p, 12), r.rows[0].id]);
  await pool.query("DELETE FROM sessions WHERE user_id = $1", [r.rows[0].id]);
  console.log(`Password updated for ${u.toLowerCase()}. They were logged out everywhere.`);
  await pool.end();
})().catch((e) => { console.error(e.message); process.exit(1); });
