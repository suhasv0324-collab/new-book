# KALA TAILORS measurement book (Supabase version)

Accounts and customer records are stored in a free Supabase (Postgres) database, so they survive restarts and open on any device.

## 1. Supabase
1. Sign up at supabase.com and create a New project. Choose a database password made of letters and numbers only (symbols must be URL-encoded) and save it. Pick the region nearest you.
2. When the project is ready, click Connect, choose the Session pooler connection string (URI), and copy it. Replace [YOUR-PASSWORD] with your database password.

## 2. Render
1. Push this folder to GitHub.
2. On render.com, create a Web Service from the repo: Build `npm install`, Start `npm start`, Free instance.
3. Under Environment, add `DATABASE_URL` (the string from Supabase) and `NODE_ENV=production`.
4. Deploy. The log should say "Database ready." and then "KALA TAILORS running".

The tables are created automatically. Open the site, create the tailor's account, then add `ALLOW_SIGNUP=false` on Render so nobody else can sign up.

## Run on your computer
Copy `.env.example` to `.env`, fill in `DATABASE_URL`, then `npm install` and `npm run dev`. Open http://localhost:3000

## Forgotten password
`DATABASE_URL=... node reset-password.js <username> <new-password>`
